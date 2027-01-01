package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/secentral/secentral/internal/model"
)

const (
	wireGuardBackend    = "wireguard"
	wireGuardInterface  = "secentral-wg0"
	wireGuardService    = "wg-quick@secentral-wg0"
	wireGuardBinary     = "/usr/bin/wg"
	wireGuardQuick      = "/usr/bin/wg-quick"
	wireGuardConfigDir  = "/etc/wireguard"
	wireGuardConfigPath = "/etc/wireguard/secentral-wg0.conf"
)

var wireGuardPeerIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
var wireGuardHostnamePattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

func defaultWireGuardConfig() model.WireGuardConfig {
	return model.WireGuardConfig{
		Backend:       wireGuardBackend,
		InterfaceName: wireGuardInterface,
		Addresses:     []string{},
		Peers:         []model.WireGuardPeer{},
	}
}

func wireGuardStringList(values []string) []string {
	if len(values) == 0 {
		return []string{}
	}
	return append([]string{}, values...)
}

func (d *Dispatcher) handleVPNRequest(ctx context.Context, req Request) Response {
	switch req.Action {
	case "get_vpn_overview":
		config := defaultWireGuardConfig()
		if err := decodeOptionalPayload(req.Payload, &config); err != nil {
			return errResp(req.ID, "get_vpn_overview: invalid payload")
		}
		overview, err := d.wireGuardOverview(ctx, config)
		if err != nil {
			return errResp(req.ID, "get_vpn_overview: "+err.Error())
		}
		return okResp(req.ID, overview)
	case "apply_vpn_config":
		var config model.WireGuardConfig
		if err := decodePayload(req.Payload, &config); err != nil {
			return errResp(req.ID, "apply_vpn_config: invalid payload")
		}
		overview, err := d.applyWireGuardConfig(ctx, config)
		if err != nil {
			return errResp(req.ID, "apply_vpn_config: "+err.Error())
		}
		return okResp(req.ID, overview)
	case "generate_vpn_peer_identity":
		if err := validateRootOwnedRegularFile(wireGuardBinary, true); err != nil {
			return errResp(req.ID, "generate_vpn_peer_identity: WireGuard executable is unavailable or untrusted")
		}
		privateKey, err := generateWireGuardPrivateKey(ctx)
		if err != nil {
			return errResp(req.ID, "generate_vpn_peer_identity: "+err.Error())
		}
		publicKey, err := wireGuardPublicKey(ctx, privateKey)
		if err != nil {
			return errResp(req.ID, "generate_vpn_peer_identity: "+err.Error())
		}
		return okResp(req.ID, model.VPNPeerKeyPair{PrivateKey: privateKey, PublicKey: publicKey})
	case "control_vpn":
		var request model.VPNControlRequest
		if err := decodePayload(req.Payload, &request); err != nil {
			return errResp(req.ID, "control_vpn: invalid payload")
		}
		overview, err := d.controlWireGuard(ctx, request)
		if err != nil {
			return errResp(req.ID, "control_vpn: "+err.Error())
		}
		return okResp(req.ID, overview)
	default:
		return errResp(req.ID, "unsupported VPN action")
	}
}

func validateWireGuardConfig(config model.WireGuardConfig) error {
	if config.Backend != "" && config.Backend != wireGuardBackend {
		return errors.New("only the WireGuard backend is supported in this release")
	}
	if config.InterfaceName != wireGuardInterface {
		return fmt.Errorf("managed WireGuard interface must be %s", wireGuardInterface)
	}
	if len(config.Addresses) == 0 || len(config.Addresses) > 8 {
		return errors.New("WireGuard requires between one and eight interface addresses")
	}
	seenAddresses := make(map[netip.Prefix]struct{}, len(config.Addresses))
	for _, raw := range config.Addresses {
		canonical := strings.TrimSpace(raw)
		prefix, err := netip.ParsePrefix(canonical)
		if err != nil || raw != canonical || prefix.String() != canonical || !prefix.Addr().IsGlobalUnicast() {
			return fmt.Errorf("invalid or non-canonical WireGuard interface address %q", raw)
		}
		if _, exists := seenAddresses[prefix]; exists {
			return fmt.Errorf("duplicate WireGuard interface address %q", raw)
		}
		seenAddresses[prefix] = struct{}{}
	}
	if config.ListenPort < 0 || config.ListenPort > 65535 {
		return errors.New("WireGuard listen port must be between 1 and 65535, or zero for automatic")
	}
	if config.Enabled && config.ListenPort == 0 {
		return errors.New("enabled remote-access VPN requires a fixed UDP listen port")
	}
	if config.PublicEndpoint != "" {
		if config.PublicEndpoint != strings.TrimSpace(config.PublicEndpoint) {
			return errors.New("public VPN endpoint must not contain surrounding whitespace")
		}
		if err := validateWireGuardEndpoint(config.PublicEndpoint); err != nil {
			return fmt.Errorf("invalid public VPN endpoint: %w", err)
		}
		endpointPort, err := wireGuardEndpointPort(config.PublicEndpoint)
		if err != nil || config.ListenPort == 0 || endpointPort != config.ListenPort {
			return errors.New("public VPN endpoint port must match the fixed WireGuard listen port")
		}
	}
	if config.MTU != 0 && (config.MTU < 1280 || config.MTU > 9000) {
		return errors.New("WireGuard MTU must be between 1280 and 9000, or zero for automatic")
	}
	if len(config.DNS) > 4 {
		return errors.New("WireGuard accepts at most four DNS servers")
	}
	seenDNS := make(map[netip.Addr]struct{}, len(config.DNS))
	for _, raw := range config.DNS {
		canonical := strings.TrimSpace(raw)
		address, err := netip.ParseAddr(canonical)
		if err != nil || raw != canonical || !address.IsGlobalUnicast() {
			return fmt.Errorf("invalid WireGuard DNS server %q", raw)
		}
		if _, exists := seenDNS[address]; exists {
			return fmt.Errorf("duplicate WireGuard DNS server %q", raw)
		}
		seenDNS[address] = struct{}{}
	}
	if len(config.Peers) > 64 {
		return errors.New("WireGuard accepts at most 64 managed peers")
	}
	seenIDs := make(map[string]struct{}, len(config.Peers))
	seenKeys := make(map[string]struct{}, len(config.Peers))
	type ownedRoute struct {
		prefix netip.Prefix
		peerID string
	}
	seenRoutes := make([]ownedRoute, 0)
	for _, peer := range config.Peers {
		peerMode := effectiveWireGuardPeerMode(peer.Mode, peer.AllowedIPs)
		if peerMode != "remote_access" && peerMode != "site_to_site" {
			return fmt.Errorf("invalid connection mode for WireGuard peer %s", peer.ID)
		}
		if !wireGuardPeerIDPattern.MatchString(peer.ID) {
			return fmt.Errorf("invalid WireGuard peer ID %q", peer.ID)
		}
		if _, exists := seenIDs[peer.ID]; exists {
			return fmt.Errorf("duplicate WireGuard peer ID %q", peer.ID)
		}
		seenIDs[peer.ID] = struct{}{}
		name := strings.TrimSpace(peer.Name)
		if name == "" || len(name) > 80 || strings.ContainsAny(name, "\r\n\x00") {
			return fmt.Errorf("invalid WireGuard peer name for %s", peer.ID)
		}
		if peer.PublicKey != strings.TrimSpace(peer.PublicKey) || validateWireGuardKey(peer.PublicKey) != nil {
			return fmt.Errorf("invalid public key for peer %s", peer.ID)
		}
		if _, exists := seenKeys[peer.PublicKey]; exists {
			return fmt.Errorf("duplicate public key for WireGuard peer %s", peer.ID)
		}
		seenKeys[peer.PublicKey] = struct{}{}
		if peer.Endpoint != "" {
			if peer.Endpoint != strings.TrimSpace(peer.Endpoint) {
				return fmt.Errorf("invalid endpoint for WireGuard peer %s: surrounding whitespace is not allowed", peer.ID)
			}
			if err := validateWireGuardEndpoint(peer.Endpoint); err != nil {
				return fmt.Errorf("invalid endpoint for WireGuard peer %s: %w", peer.ID, err)
			}
		}
		if peer.PersistentKeepalive < 0 || peer.PersistentKeepalive > 65535 {
			return fmt.Errorf("invalid persistent keepalive for WireGuard peer %s", peer.ID)
		}
		if len(peer.AllowedIPs) == 0 || len(peer.AllowedIPs) > 32 {
			return fmt.Errorf("WireGuard peer %s requires between one and 32 allowed networks", peer.ID)
		}
		for _, raw := range peer.AllowedIPs {
			canonical := strings.TrimSpace(raw)
			prefix, err := netip.ParsePrefix(canonical)
			if err != nil || raw != canonical || prefix != prefix.Masked() || prefix.String() != canonical {
				return fmt.Errorf("invalid or non-canonical allowed network %q for peer %s", raw, peer.ID)
			}
			if prefix.Bits() == 0 {
				return errors.New("default routes are blocked in this release to preserve SECENTRAL administrative access")
			}
			if !prefix.Addr().IsGlobalUnicast() {
				return fmt.Errorf("allowed network %s for peer %s is not unicast", prefix, peer.ID)
			}
			for _, existing := range seenRoutes {
				if existing.prefix.Contains(prefix.Addr()) || prefix.Contains(existing.prefix.Addr()) {
					return fmt.Errorf("allowed network %s for peer %s overlaps %s assigned to peer %s", prefix, peer.ID, existing.prefix, existing.peerID)
				}
			}
			seenRoutes = append(seenRoutes, ownedRoute{prefix: prefix, peerID: peer.ID})
		}
		if len(peer.AccessNetworks) > 32 {
			return fmt.Errorf("WireGuard peer %s accepts at most 32 local access networks", peer.ID)
		}
		seenAccess := make(map[string]struct{}, len(peer.AccessNetworks))
		for _, raw := range peer.AccessNetworks {
			canonical := strings.TrimSpace(raw)
			prefix, err := netip.ParsePrefix(canonical)
			if err != nil || raw != canonical || !prefix.Addr().Is4() || prefix != prefix.Masked() ||
				prefix.String() != canonical || prefix.Bits() == 0 || !prefix.Addr().IsGlobalUnicast() {
				return fmt.Errorf("invalid IPv4 LAN/VLAN access network %q for peer %s", raw, peer.ID)
			}
			if _, exists := seenAccess[canonical]; exists {
				return fmt.Errorf("duplicate LAN/VLAN access network %q for peer %s", raw, peer.ID)
			}
			seenAccess[canonical] = struct{}{}
		}
		if peerMode == "site_to_site" {
			if len(peer.AccessNetworks) == 0 {
				return fmt.Errorf("site-to-site peer %s requires at least one local LAN/VLAN network", peer.ID)
			}
			if peer.InternetAccess {
				return fmt.Errorf("site-to-site peer %s cannot use the remote-access Internet option", peer.ID)
			}
			for _, remoteRaw := range peer.AllowedIPs {
				remotePrefix, remoteErr := netip.ParsePrefix(remoteRaw)
				if remoteErr != nil {
					continue
				}
				for _, localRaw := range peer.AccessNetworks {
					localPrefix, localErr := netip.ParsePrefix(localRaw)
					if localErr == nil && (remotePrefix.Contains(localPrefix.Addr()) || localPrefix.Contains(remotePrefix.Addr())) {
						return fmt.Errorf("site-to-site peer %s remote network %s overlaps local network %s", peer.ID, remotePrefix, localPrefix)
					}
				}
			}
		}
	}
	return nil
}

func effectiveWireGuardPeerMode(raw string, allowedIPs []string) string {
	mode := strings.ToLower(strings.TrimSpace(raw))
	if mode != "" {
		return mode
	}
	for _, rawPrefix := range allowedIPs {
		prefix, err := netip.ParsePrefix(rawPrefix)
		if err == nil && prefix.Bits() < prefix.Addr().BitLen() {
			return "site_to_site"
		}
	}
	return "remote_access"
}

func validateWireGuardKey(value string) error {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil || len(decoded) != 32 || len(strings.TrimSpace(value)) != 44 {
		return errors.New("WireGuard keys must be 32-byte base64 values")
	}
	return nil
}

func validateWireGuardEndpoint(value string) error {
	host, portText, err := net.SplitHostPort(strings.TrimSpace(value))
	if err != nil || host == "" {
		return errors.New("endpoint must use host:port or [IPv6]:port")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("endpoint port must be between 1 and 65535")
	}
	if address, parseErr := netip.ParseAddr(host); parseErr == nil {
		if !address.IsGlobalUnicast() {
			return errors.New("endpoint IP must be globally routable")
		}
		return nil
	}
	if len(host) > 253 || !wireGuardHostnamePattern.MatchString(host) || strings.Contains(host, "..") {
		return errors.New("endpoint hostname is invalid")
	}
	return nil
}

func wireGuardEndpointPort(value string) (int, error) {
	_, portText, err := net.SplitHostPort(strings.TrimSpace(value))
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(portText)
}

func renderWireGuardConfig(config model.WireGuardConfig, privateKey string) ([]byte, error) {
	if err := validateWireGuardConfig(config); err != nil {
		return nil, err
	}
	if err := validateWireGuardKey(privateKey); err != nil {
		return nil, errors.New("managed WireGuard private key is invalid")
	}
	var output strings.Builder
	output.WriteString("# Managed by SECENTRAL. Manual changes are replaced after validation.\n")
	output.WriteString("[Interface]\n")
	output.WriteString("PrivateKey = " + privateKey + "\n")
	output.WriteString("Address = " + strings.Join(config.Addresses, ", ") + "\n")
	output.WriteString("SaveConfig = false\n")
	if config.ListenPort > 0 {
		fmt.Fprintf(&output, "ListenPort = %d\n", config.ListenPort)
	}
	if config.MTU > 0 {
		fmt.Fprintf(&output, "MTU = %d\n", config.MTU)
	}
	if len(config.DNS) > 0 {
		output.WriteString("DNS = " + strings.Join(config.DNS, ", ") + "\n")
	}
	for _, peer := range config.Peers {
		output.WriteString("\n# SECENTRAL peer " + peer.ID + "\n")
		output.WriteString("[Peer]\n")
		output.WriteString("PublicKey = " + peer.PublicKey + "\n")
		if peer.Endpoint != "" {
			output.WriteString("Endpoint = " + peer.Endpoint + "\n")
		}
		output.WriteString("AllowedIPs = " + strings.Join(peer.AllowedIPs, ", ") + "\n")
		if peer.PersistentKeepalive > 0 {
			fmt.Fprintf(&output, "PersistentKeepalive = %d\n", peer.PersistentKeepalive)
		}
	}
	return []byte(output.String()), nil
}

func wireGuardPrivateKey(data []byte) (string, bool) {
	inInterface := false
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "[") {
			inInterface = line == "[Interface]"
			continue
		}
		if !inInterface {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if ok && strings.EqualFold(strings.TrimSpace(key), "PrivateKey") {
			value = strings.TrimSpace(value)
			return value, validateWireGuardKey(value) == nil
		}
	}
	return "", false
}

func generateWireGuardPrivateKey(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, wireGuardBinary, "genkey")
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &boundedCommandBuffer{limit: 4096}
	if err := cmd.Run(); err != nil {
		return "", errors.New("WireGuard identity generation failed")
	}
	key := strings.TrimSpace(stdout.String())
	if err := validateWireGuardKey(key); err != nil {
		return "", errors.New("WireGuard generated an invalid identity")
	}
	return key, nil
}

func wireGuardPublicKey(ctx context.Context, privateKey string) (string, error) {
	cmd := exec.CommandContext(ctx, wireGuardBinary, "pubkey")
	cmd.Stdin = strings.NewReader(privateKey + "\n")
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &boundedCommandBuffer{limit: 4096}
	if err := cmd.Run(); err != nil {
		return "", errors.New("WireGuard public identity derivation failed")
	}
	key := strings.TrimSpace(stdout.String())
	if err := validateWireGuardKey(key); err != nil {
		return "", errors.New("WireGuard returned an invalid public identity")
	}
	return key, nil
}

type wireGuardSnapshot struct {
	existed       bool
	data          []byte
	mode          os.FileMode
	policyExisted bool
	policyData    []byte
	policyMode    os.FileMode
	active        bool
	enabled       bool
}

func (d *Dispatcher) wireGuardPolicyPath() string {
	return d.cfg.PrivilegedStateDir + "/vpn-firewall-policy.json"
}

func (d *Dispatcher) wireGuardFirewallPolicy(config model.WireGuardConfig, runtimeEnabled bool) (model.VPNFirewallPolicy, error) {
	ingress := d.cfg.Iface
	if d.cfg.Mode.IsGateway() {
		ingress = d.cfg.WANIface
	}
	policy := model.VPNFirewallPolicy{
		Enabled: runtimeEnabled, InterfaceName: wireGuardInterface,
		IngressInterface: ingress, ListenPort: config.ListenPort,
		Peers: []model.VPNFirewallPeerPolicy{},
	}
	for _, peer := range config.Peers {
		mode := effectiveWireGuardPeerMode(peer.Mode, peer.AllowedIPs)
		routed := len(peer.AccessNetworks) > 0 || peer.InternetAccess || mode == "site_to_site"
		if routed && !d.cfg.Mode.IsGateway() {
			return model.VPNFirewallPolicy{}, errors.New("LAN, VLAN or Internet access through VPN requires SECENTRAL Gateway mode")
		}
		sources := make([]string, 0, len(peer.AllowedIPs))
		for _, raw := range peer.AllowedIPs {
			prefix, err := netip.ParsePrefix(raw)
			if err == nil && prefix.Addr().Is4() {
				sources = append(sources, raw)
			}
		}
		if routed && len(sources) == 0 {
			return model.VPNFirewallPolicy{}, fmt.Errorf("peer %s needs an IPv4 tunnel address before routed access can be enabled", peer.ID)
		}
		policy.Peers = append(policy.Peers, model.VPNFirewallPeerPolicy{
			ID: peer.ID, Mode: mode, SourceNetworks: sources,
			Destinations: wireGuardStringList(peer.AccessNetworks), InternetAccess: peer.InternetAccess,
		})
	}
	return policy, nil
}

func (d *Dispatcher) persistWireGuardFirewallPolicy(policy model.VPNFirewallPolicy) error {
	data, err := json.Marshal(policy)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := writeFileAtomic(d.wireGuardPolicyPath(), data, 0600); err != nil {
		return err
	}
	return os.Chmod(d.wireGuardPolicyPath(), 0600)
}

func (d *Dispatcher) applyVPNFirewallPolicy(policy model.VPNFirewallPolicy) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.fw.ApplyVPNPolicy(policy); err != nil {
		return err
	}
	d.vpnFirewallPolicy = cloneVPNFirewallPolicy(policy)
	d.syncFirewallInternalInterfaces()
	return nil
}

func cloneVPNFirewallPolicy(policy model.VPNFirewallPolicy) model.VPNFirewallPolicy {
	result := policy
	result.Peers = make([]model.VPNFirewallPeerPolicy, len(policy.Peers))
	for index, peer := range policy.Peers {
		result.Peers[index] = peer
		result.Peers[index].SourceNetworks = append([]string(nil), peer.SourceNetworks...)
		result.Peers[index].Destinations = append([]string(nil), peer.Destinations...)
	}
	return result
}

func (d *Dispatcher) applyWireGuardConfig(ctx context.Context, config model.WireGuardConfig) (model.VPNOverview, error) {
	d.vpnMu.Lock()
	defer d.vpnMu.Unlock()
	if config.Backend == "" {
		config.Backend = wireGuardBackend
	}
	if err := validateWireGuardConfig(config); err != nil {
		return model.VPNOverview{}, err
	}
	policy, err := d.wireGuardFirewallPolicy(config, config.Enabled)
	if err != nil {
		return model.VPNOverview{}, err
	}
	if err := validateRootOwnedRegularFile(wireGuardBinary, true); err != nil {
		return model.VPNOverview{}, errors.New("WireGuard is not installed or its executable is untrusted")
	}
	if err := validateRootOwnedRegularFile(wireGuardQuick, true); err != nil {
		return model.VPNOverview{}, errors.New("wg-quick is not installed or its executable is untrusted")
	}
	if len(config.DNS) > 0 && !wireGuardResolvconfAvailable() {
		return model.VPNOverview{}, errors.New("tunnel DNS requires a trusted resolvconf implementation on this host")
	}
	if err := ensureWireGuardDirectory(); err != nil {
		return model.VPNOverview{}, err
	}

	snapshot, err := d.captureWireGuardSnapshot(ctx)
	if err != nil {
		return model.VPNOverview{}, err
	}
	privateKey, ok := wireGuardPrivateKey(snapshot.data)
	if snapshot.existed && !bytes.Contains(snapshot.data, []byte("# Managed by SECENTRAL.")) {
		return model.VPNOverview{}, errors.New("the managed WireGuard path is owned by an external configuration")
	}
	if snapshot.existed && !ok {
		return model.VPNOverview{}, errors.New("existing WireGuard identity is missing or invalid; refusing to replace it")
	}
	if !ok {
		privateKey, err = generateWireGuardPrivateKey(ctx)
		if err != nil {
			return model.VPNOverview{}, err
		}
	}
	candidate, err := renderWireGuardConfig(config, privateKey)
	if err != nil {
		return model.VPNOverview{}, err
	}
	if err := writeFileAtomic(wireGuardConfigPath, candidate, 0600); err != nil {
		return model.VPNOverview{}, fmt.Errorf("persist WireGuard configuration: %w", err)
	}
	if err := os.Chmod(wireGuardConfigPath, 0600); err != nil {
		return d.failWireGuardApply(snapshot, "secure WireGuard configuration permissions", err)
	}
	if err := validateWireGuardConfigFile(); err != nil {
		return d.failWireGuardApply(snapshot, "WireGuard configuration failed its ownership check", err)
	}
	if err := d.applyVPNFirewallPolicy(policy); err != nil {
		return d.failWireGuardApply(snapshot, "apply WireGuard firewall policy", err)
	}
	if err := d.persistWireGuardFirewallPolicy(policy); err != nil {
		return d.failWireGuardApply(snapshot, "persist WireGuard firewall rollback state", err)
	}
	if config.Enabled {
		err = d.sysd.EnableService(ctx, wireGuardService)
		if err == nil {
			if snapshot.active {
				err = d.sysd.RestartService(ctx, wireGuardService)
			} else {
				err = d.sysd.StartService(ctx, wireGuardService)
			}
			if err == nil {
				err = d.verifyWireGuardActive(ctx)
			}
		} else {
			return d.failWireGuardApply(snapshot, "enable WireGuard", err)
		}
		if err != nil {
			return d.failWireGuardApply(snapshot, "apply WireGuard configuration", err)
		}
	} else {
		if err := d.sysd.StopService(ctx, wireGuardService); err != nil {
			return d.failWireGuardApply(snapshot, "stop WireGuard before committing disabled state", err)
		}
		if err := d.sysd.DisableService(ctx, wireGuardService); err != nil {
			return d.failWireGuardApply(snapshot, "disable WireGuard boot recovery", err)
		}
	}
	return d.wireGuardOverview(ctx, config)
}

func (d *Dispatcher) controlWireGuard(ctx context.Context, request model.VPNControlRequest) (model.VPNOverview, error) {
	d.vpnMu.Lock()
	defer d.vpnMu.Unlock()
	config := request.Config
	if config.Backend == "" {
		config.Backend = wireGuardBackend
	}
	if err := validateWireGuardConfig(config); err != nil {
		return model.VPNOverview{}, err
	}
	if err := validateWireGuardConfigFile(); err != nil {
		return model.VPNOverview{}, errors.New("WireGuard must have a trusted managed configuration before it can be controlled")
	}
	if data, err := os.ReadFile(wireGuardConfigPath); err != nil {
		return model.VPNOverview{}, errors.New("WireGuard must be configured before it can be controlled")
	} else {
		if !bytes.Contains(data, []byte("# Managed by SECENTRAL.")) {
			return model.VPNOverview{}, errors.New("the WireGuard configuration is not owned by SECENTRAL")
		}
		if _, ok := wireGuardPrivateKey(data); !ok {
			return model.VPNOverview{}, errors.New("managed WireGuard identity is invalid")
		}
	}
	snapshot, err := d.captureWireGuardSnapshot(ctx)
	if err != nil {
		return model.VPNOverview{}, err
	}
	policyEnabled := request.Action == "enable" || request.Action == "start" || request.Action == "restart"
	policy, err := d.wireGuardFirewallPolicy(config, policyEnabled)
	if err != nil {
		return model.VPNOverview{}, err
	}
	if policyEnabled {
		if err := d.applyVPNFirewallPolicy(policy); err != nil {
			return d.failWireGuardApply(snapshot, "apply WireGuard firewall policy", err)
		}
		if err := d.persistWireGuardFirewallPolicy(policy); err != nil {
			return d.failWireGuardApply(snapshot, "persist WireGuard firewall rollback state", err)
		}
	}
	switch request.Action {
	case "enable":
		if err = d.sysd.EnableService(ctx, wireGuardService); err == nil {
			err = d.sysd.StartService(ctx, wireGuardService)
		}
	case "disable":
		if err = d.sysd.StopService(ctx, wireGuardService); err == nil {
			err = d.sysd.DisableService(ctx, wireGuardService)
		}
	case "start":
		err = d.sysd.StartService(ctx, wireGuardService)
	case "stop":
		err = d.sysd.StopService(ctx, wireGuardService)
	case "restart":
		err = d.sysd.RestartService(ctx, wireGuardService)
	default:
		return model.VPNOverview{}, errors.New("unsupported WireGuard control action")
	}
	if err != nil {
		return d.failWireGuardApply(snapshot, "WireGuard "+request.Action+" failed", err)
	}
	if !policyEnabled {
		if err := d.applyVPNFirewallPolicy(policy); err != nil {
			return d.failWireGuardApply(snapshot, "clear WireGuard firewall policy", err)
		}
		if err := d.persistWireGuardFirewallPolicy(policy); err != nil {
			return d.failWireGuardApply(snapshot, "persist cleared WireGuard firewall state", err)
		}
	}
	if request.Action == "enable" || request.Action == "start" || request.Action == "restart" {
		if err := d.verifyWireGuardActive(ctx); err != nil {
			return d.failWireGuardApply(snapshot, "WireGuard "+request.Action+" verification failed", err)
		}
	}
	return d.wireGuardOverview(ctx, config)
}

func ensureWireGuardDirectory() error {
	if _, err := os.Lstat(wireGuardConfigDir); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(wireGuardConfigDir, 0700); err != nil {
			return fmt.Errorf("prepare WireGuard configuration directory: %w", err)
		}
	} else if err != nil {
		return errors.New("inspect WireGuard configuration directory")
	} else if err := validateRootOwnedDirectory(wireGuardConfigDir); err != nil {
		return errors.New("WireGuard configuration directory failed its ownership check")
	}
	if err := os.Chmod(wireGuardConfigDir, 0700); err != nil {
		return errors.New("secure WireGuard configuration directory")
	}
	if err := validateRootOwnedDirectory(wireGuardConfigDir); err != nil {
		return errors.New("WireGuard configuration directory failed its ownership check")
	}
	return nil
}

func validateWireGuardConfigFile() error {
	if err := validateRootOwnedRegularFile(wireGuardConfigPath, false); err != nil {
		return err
	}
	info, err := os.Stat(wireGuardConfigPath)
	if err != nil {
		return err
	}
	if info.Mode().Perm()&0077 != 0 {
		return errors.New("WireGuard configuration must not be readable by group or others")
	}
	return nil
}

func wireGuardResolvconfAvailable() bool {
	for _, path := range []string{"/usr/sbin/resolvconf", "/usr/bin/resolvconf"} {
		if validateRootOwnedRegularFile(path, true) == nil {
			return true
		}
	}
	return false
}

func (d *Dispatcher) captureWireGuardSnapshot(ctx context.Context) (wireGuardSnapshot, error) {
	status, _ := d.sysd.ServiceStatus(ctx, wireGuardService)
	enabled, enabledErr := d.sysd.ServiceEnabled(ctx, wireGuardService)
	if enabledErr != nil {
		return wireGuardSnapshot{}, fmt.Errorf("read WireGuard boot state: %w", enabledErr)
	}
	snapshot := wireGuardSnapshot{active: status == "active", enabled: enabled, mode: 0600, policyMode: 0600}
	policyPath := d.wireGuardPolicyPath()
	if err := validateRootOwnedRegularFile(policyPath, false); err == nil {
		data, readErr := os.ReadFile(policyPath)
		if readErr != nil {
			return wireGuardSnapshot{}, errors.New("read existing VPN firewall policy")
		}
		info, statErr := os.Stat(policyPath)
		if statErr != nil || info.Mode().Perm()&0077 != 0 {
			return wireGuardSnapshot{}, errors.New("existing VPN firewall policy is not a private root-owned file")
		}
		snapshot.policyExisted = true
		snapshot.policyData = data
		snapshot.policyMode = info.Mode().Perm()
	} else if !errors.Is(err, os.ErrNotExist) {
		return wireGuardSnapshot{}, errors.New("existing VPN firewall policy is not trusted")
	}
	if err := validateWireGuardConfigFile(); errors.Is(err, os.ErrNotExist) {
		return snapshot, nil
	} else if err != nil {
		return snapshot, errors.New("existing WireGuard configuration is not a trusted root-owned file")
	}
	data, err := os.ReadFile(wireGuardConfigPath)
	if err != nil {
		return snapshot, errors.New("read existing WireGuard configuration")
	}
	info, err := os.Stat(wireGuardConfigPath)
	if err != nil {
		return snapshot, errors.New("inspect existing WireGuard configuration")
	}
	snapshot.existed = true
	snapshot.data = data
	snapshot.mode = info.Mode().Perm()
	return snapshot, nil
}

func (d *Dispatcher) restoreWireGuardSnapshot(ctx context.Context, snapshot wireGuardSnapshot) error {
	var restoreErr error
	if snapshot.existed {
		if err := writeFileAtomic(wireGuardConfigPath, snapshot.data, snapshot.mode); err != nil {
			restoreErr = err
		}
	} else if err := os.Remove(wireGuardConfigPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		restoreErr = err
	}
	policy := model.VPNFirewallPolicy{Enabled: false}
	policyPath := d.wireGuardPolicyPath()
	if snapshot.policyExisted {
		if err := json.Unmarshal(snapshot.policyData, &policy); err != nil {
			if restoreErr == nil {
				restoreErr = errors.New("decode previous VPN firewall policy")
			}
		} else if err := writeFileAtomic(policyPath, snapshot.policyData, snapshot.policyMode); err != nil && restoreErr == nil {
			restoreErr = err
		}
	} else if err := os.Remove(policyPath); err != nil && !errors.Is(err, os.ErrNotExist) && restoreErr == nil {
		restoreErr = err
	}
	if err := d.applyVPNFirewallPolicy(policy); err != nil && restoreErr == nil {
		restoreErr = err
	}
	if snapshot.enabled {
		if err := d.sysd.EnableService(ctx, wireGuardService); err != nil && restoreErr == nil {
			restoreErr = err
		}
	} else if err := d.sysd.DisableService(ctx, wireGuardService); err != nil && restoreErr == nil {
		restoreErr = err
	}
	if snapshot.active {
		if err := d.sysd.RestartService(ctx, wireGuardService); err != nil && restoreErr == nil {
			restoreErr = err
		}
	} else if err := d.sysd.StopService(ctx, wireGuardService); err != nil && restoreErr == nil {
		restoreErr = err
	}
	return restoreErr
}

func (d *Dispatcher) failWireGuardApply(snapshot wireGuardSnapshot, operation string, cause error) (model.VPNOverview, error) {
	rollbackContext, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if rollbackErr := d.restoreWireGuardSnapshot(rollbackContext, snapshot); rollbackErr != nil {
		return model.VPNOverview{}, fmt.Errorf("%s: %v; rollback failed: %w", operation, cause, rollbackErr)
	}
	return model.VPNOverview{}, fmt.Errorf("%s; previous state restored: %w", operation, cause)
}

func (d *Dispatcher) verifyWireGuardActive(ctx context.Context) error {
	status, err := d.sysd.ServiceStatus(ctx, wireGuardService)
	if err != nil || status != "active" {
		return fmt.Errorf("WireGuard service did not reach active state (%s)", status)
	}
	cmd := exec.CommandContext(ctx, wireGuardBinary, "show", wireGuardInterface, "dump")
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &boundedCommandBuffer{limit: 4096}
	if err := cmd.Run(); err != nil || strings.TrimSpace(stdout.String()) == "" {
		return errors.New("WireGuard interface verification failed")
	}
	return nil
}

func (d *Dispatcher) wireGuardOverview(ctx context.Context, config model.WireGuardConfig) (model.VPNOverview, error) {
	if config.InterfaceName == "" {
		config = defaultWireGuardConfig()
	}
	overview := model.VPNOverview{
		Backend:           wireGuardBackend,
		OperatingMode:     d.cfg.Mode,
		InterfaceName:     wireGuardInterface,
		PublicEndpoint:    config.PublicEndpoint,
		Addresses:         wireGuardStringList(config.Addresses),
		ListenPort:        config.ListenPort,
		MTU:               config.MTU,
		DNS:               wireGuardStringList(config.DNS),
		Peers:             []model.WireGuardPeerRuntime{},
		Routes:            []string{},
		DefaultRouteGuard: true,
		ObservedAt:        time.Now().UTC().Format(time.RFC3339Nano),
		Issues:            []string{},
	}
	if d.cfg.Mode.IsGateway() {
		overview.IngressInterface = d.cfg.WANIface
	} else {
		overview.IngressInterface = d.cfg.Iface
	}
	if err := validateRootOwnedRegularFile(wireGuardBinary, true); err != nil || validateRootOwnedRegularFile(wireGuardQuick, true) != nil {
		overview.Issues = append(overview.Issues, "WireGuard não está instalado ou não passou pela verificação de integridade.")
		return overview, nil
	}
	overview.Installed = true
	versionOutput, _ := runBoundedCommand(ctx, wireGuardBinary, "--version")
	overview.Version = strings.TrimSpace(strings.Split(versionOutput, "\n")[0])
	if configErr := validateWireGuardConfigFile(); configErr == nil {
		if data, readErr := os.ReadFile(wireGuardConfigPath); readErr == nil {
			if !bytes.Contains(data, []byte("# Managed by SECENTRAL.")) {
				overview.Issues = append(overview.Issues, "O caminho reservado da VPN contém uma configuração não gerenciada; o SECENTRAL não irá controlá-la.")
			} else if privateKey, ok := wireGuardPrivateKey(data); ok {
				overview.Configured = true
				overview.PublicKey, _ = wireGuardPublicKey(ctx, privateKey)
			} else {
				overview.Issues = append(overview.Issues, "A identidade WireGuard gerenciada está ausente ou inválida.")
			}
		}
	} else if !errors.Is(configErr, os.ErrNotExist) {
		overview.Issues = append(overview.Issues, "A configuração WireGuard existe, mas suas permissões ou posse não são seguras.")
	}
	status, statusErr := d.sysd.ServiceStatus(ctx, wireGuardService)
	if statusErr != nil {
		overview.Issues = append(overview.Issues, "Não foi possível confirmar o estado do serviço WireGuard.")
		status = "unknown"
	}
	overview.ServiceStatus = status
	overview.Active = status == "active"
	enabled, enabledErr := d.sysd.ServiceEnabled(ctx, wireGuardService)
	if enabledErr != nil {
		overview.Issues = append(overview.Issues, "Não foi possível confirmar a recuperação do túnel após reinicialização.")
	}
	overview.Enabled = enabled
	for _, peer := range config.Peers {
		overview.Peers = append(overview.Peers, model.WireGuardPeerRuntime{
			ID: peer.ID, Name: peer.Name, Mode: effectiveWireGuardPeerMode(peer.Mode, peer.AllowedIPs),
			PublicKey: peer.PublicKey, Endpoint: peer.Endpoint,
			AllowedIPs: wireGuardStringList(peer.AllowedIPs), AccessNetworks: wireGuardStringList(peer.AccessNetworks),
			InternetAccess: peer.InternetAccess, PersistentKeepalive: peer.PersistentKeepalive,
		})
	}
	hasRoutedPeer := false
	for _, peer := range config.Peers {
		hasRoutedPeer = hasRoutedPeer || len(peer.AccessNetworks) > 0 || peer.InternetAccess ||
			effectiveWireGuardPeerMode(peer.Mode, peer.AllowedIPs) == "site_to_site"
	}
	if config.PublicEndpoint == "" {
		overview.Issues = append(overview.Issues, "Defina o endpoint público para gerar configurações de clientes remotos.")
	}
	if hasRoutedPeer && !d.cfg.Mode.IsGateway() {
		overview.Issues = append(overview.Issues, "Acesso roteado à LAN/VLAN exige o modo Gateway.")
	}
	if d.cfg.Mode.IsGateway() {
		if data, readErr := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); readErr == nil {
			overview.ForwardingReady = strings.TrimSpace(string(data)) == "1"
		}
	}
	policy, policyErr := d.wireGuardFirewallPolicy(config, overview.Active)
	if policyErr != nil {
		overview.Issues = append(overview.Issues, policyErr.Error())
	} else if overview.Active {
		firewallReady, firewallErr := d.fw.VPNPolicyStatus(policy)
		overview.FirewallReady = firewallErr == nil && firewallReady
		if firewallErr != nil || !firewallReady {
			overview.Issues = append(overview.Issues, "O túnel está ativo, mas a política de entrada/roteamento da VPN não foi confirmada no firewall.")
		}
	}
	overview.RemoteAccessReady = overview.Active && overview.FirewallReady && overview.ForwardingReady &&
		hasRoutedPeer && config.PublicEndpoint != ""
	if !overview.Active {
		return overview, nil
	}
	if link, linkErr := net.InterfaceByName(wireGuardInterface); linkErr == nil {
		if addresses, addressErr := link.Addrs(); addressErr == nil {
			overview.Addresses = overview.Addresses[:0]
			for _, address := range addresses {
				overview.Addresses = append(overview.Addresses, address.String())
			}
			sort.Strings(overview.Addresses)
		}
	}
	overview.ReceiveErrors = readWireGuardInterfaceCounter("rx_errors")
	overview.TransmitErrors = readWireGuardInterfaceCounter("tx_errors")
	dump, err := readWireGuardDump(ctx)
	if err != nil {
		overview.Issues = append(overview.Issues, "A interface está ativa, mas sua telemetria não pôde ser lida.")
		return overview, nil
	}
	overview.PublicKey = dump.publicKey
	if dump.listenPort > 0 {
		overview.ListenPort = dump.listenPort
	}
	for index := range overview.Peers {
		if runtime, exists := dump.peers[overview.Peers[index].PublicKey]; exists {
			overview.Peers[index].Endpoint = runtime.Endpoint
			overview.Peers[index].LatestHandshake = runtime.LatestHandshake
			overview.Peers[index].Connected = runtime.Connected
			overview.Peers[index].ReceiveBytes = runtime.ReceiveBytes
			overview.Peers[index].TransmitBytes = runtime.TransmitBytes
			overview.Routes = append(overview.Routes, runtime.AllowedIPs...)
		}
	}
	overview.Routes = uniqueSortedStrings(overview.Routes)
	return overview, nil
}

func readWireGuardInterfaceCounter(name string) uint64 {
	if name != "rx_errors" && name != "tx_errors" {
		return 0
	}
	data, err := os.ReadFile("/sys/class/net/" + wireGuardInterface + "/statistics/" + name)
	if err != nil {
		return 0
	}
	value, _ := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	return value
}

func uniqueSortedStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

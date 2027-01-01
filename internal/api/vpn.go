package api

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/secentral/secentral/internal/auth"
	"github.com/secentral/secentral/internal/model"
	"github.com/secentral/secentral/internal/requestaudit"
)

const wireGuardConfigKey = "vpn.wireguard.config.v1"

type VPNStore interface {
	GetConfig(key string, dst any) error
	SetConfig(key string, value any) error
}

type vpnPrivilegedClient interface {
	GetVPNOverview(context.Context, model.WireGuardConfig) (model.VPNOverview, error)
	ApplyVPNConfig(context.Context, model.WireGuardConfig) (model.VPNOverview, error)
	GenerateVPNPeerIdentity(context.Context) (model.VPNPeerKeyPair, error)
	ControlVPN(context.Context, string, model.WireGuardConfig) error
}

type VPNHandler struct {
	store  VPNStore
	daemon vpnPrivilegedClient
	audit  SettingsAuditStore
	mu     sync.Mutex
}

func NewVPNHandler(store VPNStore, daemon vpnPrivilegedClient, audit SettingsAuditStore) *VPNHandler {
	return &VPNHandler{store: store, daemon: daemon, audit: audit}
}

func vpnDefaultConfig() model.WireGuardConfig {
	return model.WireGuardConfig{
		Backend:       "wireguard",
		InterfaceName: "secentral-wg0",
		Addresses:     []string{},
		Peers:         []model.WireGuardPeer{},
	}
}

func normalizeVPNOverviewCollections(overview model.VPNOverview) model.VPNOverview {
	if overview.Addresses == nil {
		overview.Addresses = []string{}
	}
	if overview.DNS == nil {
		overview.DNS = []string{}
	}
	if overview.Peers == nil {
		overview.Peers = []model.WireGuardPeerRuntime{}
	}
	for index := range overview.Peers {
		if overview.Peers[index].AllowedIPs == nil {
			overview.Peers[index].AllowedIPs = []string{}
		}
		if overview.Peers[index].AccessNetworks == nil {
			overview.Peers[index].AccessNetworks = []string{}
		}
	}
	if overview.Routes == nil {
		overview.Routes = []string{}
	}
	if overview.Issues == nil {
		overview.Issues = []string{}
	}
	return overview
}

func (h *VPNHandler) loadConfig() (model.WireGuardConfig, error) {
	config := vpnDefaultConfig()
	if err := h.store.GetConfig(wireGuardConfigKey, &config); err != nil {
		return config, err
	}
	if config.Addresses == nil {
		config.Addresses = []string{}
	}
	if config.DNS == nil {
		config.DNS = []string{}
	}
	if config.Peers == nil {
		config.Peers = []model.WireGuardPeer{}
	}
	for index := range config.Peers {
		config.Peers[index].Mode = normalizeVPNPeerMode(config.Peers[index].Mode, config.Peers[index].AllowedIPs)
		if config.Peers[index].AllowedIPs == nil {
			config.Peers[index].AllowedIPs = []string{}
		}
		if config.Peers[index].AccessNetworks == nil {
			config.Peers[index].AccessNetworks = []string{}
		}
	}
	if config.Backend == "" {
		config.Backend = "wireguard"
	}
	if config.InterfaceName == "" {
		config.InterfaceName = "secentral-wg0"
	}
	return config, nil
}

func (h *VPNHandler) Overview(w http.ResponseWriter, r *http.Request) {
	if h.store == nil || h.daemon == nil {
		writeError(w, http.StatusServiceUnavailable, "VPN controller is unavailable")
		return
	}
	config, err := h.loadConfig()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read VPN configuration")
		return
	}
	overview, err := h.daemon.GetVPNOverview(r.Context(), config)
	if err != nil {
		writeError(w, http.StatusBadGateway, "read VPN status: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, normalizeVPNOverviewCollections(overview))
}

func (h *VPNHandler) SaveConfig(w http.ResponseWriter, r *http.Request) {
	if h.store == nil || h.daemon == nil {
		writeError(w, http.StatusServiceUnavailable, "VPN controller is unavailable")
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	var candidate model.WireGuardConfig
	if err := decodeBody(r, &candidate); err != nil {
		writeError(w, http.StatusBadRequest, "invalid WireGuard configuration")
		return
	}
	if candidate.Backend == "" {
		candidate.Backend = "wireguard"
	}
	if candidate.InterfaceName == "" {
		candidate.InterfaceName = "secentral-wg0"
	}
	for index := range candidate.Peers {
		if !validVPNPeerMode(candidate.Peers[index].Mode) {
			writeError(w, http.StatusUnprocessableEntity, "VPN peer mode must be remote_access or site_to_site")
			return
		}
		candidate.Peers[index].Mode = normalizeVPNPeerMode(candidate.Peers[index].Mode, candidate.Peers[index].AllowedIPs)
		normalized, normalizeErr := normalizeVPNAccessNetworks(candidate.Peers[index].AccessNetworks)
		if normalizeErr != nil {
			writeError(w, http.StatusUnprocessableEntity, normalizeErr.Error())
			return
		}
		candidate.Peers[index].AccessNetworks = normalized
	}
	previous, err := h.loadConfig()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read current VPN configuration")
		return
	}
	if err := h.store.SetConfig(wireGuardConfigKey, candidate); err != nil {
		recordVPNAudit(h.audit, r, "vpn.wireguard.config.update", "failure", map[string]any{"stage": "persist"})
		writeError(w, http.StatusInternalServerError, "persist VPN configuration")
		return
	}
	overview, err := h.daemon.ApplyVPNConfig(r.Context(), candidate)
	if err != nil {
		if rollbackErr := h.store.SetConfig(wireGuardConfigKey, previous); rollbackErr != nil {
			slog.Error("rollback VPN desired configuration", "err", rollbackErr)
		}
		recordVPNAudit(h.audit, r, "vpn.wireguard.config.update", "failure", map[string]any{"stage": "apply"})
		writeError(w, http.StatusBadGateway, "apply VPN configuration: "+err.Error())
		return
	}
	recordVPNAudit(h.audit, r, "vpn.wireguard.config.update", "success", map[string]any{
		"interface": candidate.InterfaceName,
		"enabled":   candidate.Enabled,
		"addresses": len(candidate.Addresses),
		"peers":     len(candidate.Peers),
		"routes":    vpnRouteCount(candidate),
	})
	writeJSON(w, http.StatusOK, normalizeVPNOverviewCollections(overview))
}

func (h *VPNHandler) Control(w http.ResponseWriter, r *http.Request) {
	if h.store == nil || h.daemon == nil {
		writeError(w, http.StatusServiceUnavailable, "VPN controller is unavailable")
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	action := r.PathValue("action")
	switch action {
	case "enable", "disable", "start", "stop", "restart":
	default:
		writeError(w, http.StatusBadRequest, "unsupported VPN control action")
		return
	}
	config, err := h.loadConfig()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read VPN configuration")
		return
	}
	previous := config
	if action == "enable" {
		config.Enabled = true
	} else if action == "disable" {
		config.Enabled = false
	}
	if config.Enabled != previous.Enabled {
		if err := h.store.SetConfig(wireGuardConfigKey, config); err != nil {
			recordVPNAudit(h.audit, r, "vpn.wireguard."+action, "failure", map[string]any{"stage": "persist"})
			writeError(w, http.StatusInternalServerError, "persist VPN lifecycle state")
			return
		}
	}
	if err := h.daemon.ControlVPN(r.Context(), action, config); err != nil {
		if config.Enabled != previous.Enabled {
			if rollbackErr := h.store.SetConfig(wireGuardConfigKey, previous); rollbackErr != nil {
				slog.Error("rollback VPN lifecycle state", "err", rollbackErr)
			}
		}
		recordVPNAudit(h.audit, r, "vpn.wireguard."+action, "failure", map[string]any{"stage": "runtime"})
		writeError(w, http.StatusBadGateway, "control VPN: "+err.Error())
		return
	}
	overview, err := h.daemon.GetVPNOverview(r.Context(), config)
	if err != nil {
		recordVPNAudit(h.audit, r, "vpn.wireguard."+action, "failure", map[string]any{"stage": "verify"})
		writeError(w, http.StatusBadGateway, "verify VPN status: "+err.Error())
		return
	}
	recordVPNAudit(h.audit, r, "vpn.wireguard."+action, "success", map[string]any{
		"active": overview.Active, "enabled": overview.Enabled,
	})
	writeJSON(w, http.StatusOK, normalizeVPNOverviewCollections(overview))
}

var vpnProvisionIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// ProvisionPeer creates a random remote-client identity, persists only its
// public half and returns the client configuration exactly once. HTTP caches
// are explicitly disabled because the response contains the remote private
// key; no key material is included in audit details.
func (h *VPNHandler) ProvisionPeer(w http.ResponseWriter, r *http.Request) {
	if h.store == nil || h.daemon == nil {
		writeError(w, http.StatusServiceUnavailable, "VPN controller is unavailable")
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	var request model.VPNPeerProvisionRequest
	if err := decodeBody(r, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid remote-access client request")
		return
	}
	request.ID = strings.TrimSpace(request.ID)
	request.Name = strings.TrimSpace(request.Name)
	if !validVPNPeerMode(request.Mode) {
		writeError(w, http.StatusUnprocessableEntity, "VPN peer mode must be remote_access or site_to_site")
		return
	}
	request.Mode = normalizeVPNPeerMode(request.Mode, request.RemoteNetworks)
	request.Address = strings.TrimSpace(request.Address)
	if !vpnProvisionIDPattern.MatchString(request.ID) || request.Name == "" || len([]rune(request.Name)) > 80 {
		writeError(w, http.StatusUnprocessableEntity, "client name or stable ID is invalid")
		return
	}
	clientAddress, err := netip.ParsePrefix(request.Address)
	if err != nil || !clientAddress.Addr().Is4() || !clientAddress.Addr().IsGlobalUnicast() || clientAddress.Bits() != 32 || clientAddress.String() != request.Address {
		writeError(w, http.StatusUnprocessableEntity, "client tunnel address must be a canonical IPv4 /32, for example 10.44.0.2/32")
		return
	}
	request.AccessNetworks, err = normalizeVPNAccessNetworks(request.AccessNetworks)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	request.RemoteNetworks, err = normalizeVPNAccessNetworks(request.RemoteNetworks)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "invalid remote branch network: "+err.Error())
		return
	}
	if request.Mode == "site_to_site" {
		if len(request.RemoteNetworks) == 0 || len(request.AccessNetworks) == 0 {
			writeError(w, http.StatusUnprocessableEntity, "site-to-site requires at least one local network and one remote branch network")
			return
		}
		if request.InternetAccess {
			writeError(w, http.StatusUnprocessableEntity, "site-to-site uses explicit routed networks; Internet access must be configured separately")
			return
		}
		if vpnNetworkListsOverlap(request.RemoteNetworks, request.AccessNetworks) {
			writeError(w, http.StatusUnprocessableEntity, "remote branch networks must not overlap local SECENTRAL LAN/VLAN networks")
			return
		}
	} else if len(request.RemoteNetworks) > 0 {
		writeError(w, http.StatusUnprocessableEntity, "remote branch networks are available only for site-to-site peers")
		return
	}
	if request.PersistentKeepalive < 0 || request.PersistentKeepalive > 65535 {
		writeError(w, http.StatusUnprocessableEntity, "persistent keepalive must be between 0 and 65535 seconds")
		return
	}

	previous, err := h.loadConfig()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "read current VPN configuration")
		return
	}
	if previous.PublicEndpoint == "" || previous.ListenPort == 0 || len(previous.Addresses) == 0 {
		writeError(w, http.StatusConflict, "save the VPN address, fixed listen port and public endpoint before creating a client")
		return
	}
	if !vpnClientAddressBelongsToTunnel(clientAddress, previous.Addresses) {
		writeError(w, http.StatusUnprocessableEntity, "client address must belong to the configured VPN network and differ from the SECENTRAL address")
		return
	}
	for _, peer := range previous.Peers {
		if peer.ID == request.ID {
			writeError(w, http.StatusConflict, "a VPN client with this ID already exists")
			return
		}
	}
	current, err := h.daemon.GetVPNOverview(r.Context(), previous)
	if err != nil {
		writeError(w, http.StatusBadGateway, "read SECENTRAL VPN identity: "+err.Error())
		return
	}
	if !current.Configured || current.PublicKey == "" {
		writeError(w, http.StatusConflict, "apply the base VPN configuration once before creating a client")
		return
	}
	if (len(request.AccessNetworks) > 0 || len(request.RemoteNetworks) > 0 || request.InternetAccess) && !current.OperatingMode.IsGateway() {
		writeError(w, http.StatusConflict, "LAN, VLAN or Internet access through VPN requires SECENTRAL Gateway mode")
		return
	}

	identity, err := h.daemon.GenerateVPNPeerIdentity(r.Context())
	if err != nil {
		recordVPNAudit(h.audit, r, "vpn.wireguard.peer.provision", "failure", map[string]any{"stage": "identity", "peer_id": request.ID})
		writeError(w, http.StatusBadGateway, "generate VPN client identity: "+err.Error())
		return
	}
	candidate := previous
	allowedIPs := append([]string{request.Address}, request.RemoteNetworks...)
	candidate.Peers = append(append([]model.WireGuardPeer{}, previous.Peers...), model.WireGuardPeer{
		ID: request.ID, Name: request.Name, Mode: request.Mode, PublicKey: identity.PublicKey,
		AllowedIPs: allowedIPs, AccessNetworks: request.AccessNetworks,
		InternetAccess: request.InternetAccess, PersistentKeepalive: request.PersistentKeepalive,
	})
	if err := h.store.SetConfig(wireGuardConfigKey, candidate); err != nil {
		recordVPNAudit(h.audit, r, "vpn.wireguard.peer.provision", "failure", map[string]any{"stage": "persist", "peer_id": request.ID})
		writeError(w, http.StatusInternalServerError, "persist generated VPN client")
		return
	}
	overview, err := h.daemon.ApplyVPNConfig(r.Context(), candidate)
	if err != nil {
		if rollbackErr := h.store.SetConfig(wireGuardConfigKey, previous); rollbackErr != nil {
			slog.Error("rollback provisioned VPN peer", "err", rollbackErr)
		}
		recordVPNAudit(h.audit, r, "vpn.wireguard.peer.provision", "failure", map[string]any{"stage": "apply", "peer_id": request.ID})
		writeError(w, http.StatusBadGateway, "apply generated VPN client: "+err.Error())
		return
	}
	clientConfig := renderVPNClientConfig(identity.PrivateKey, current.PublicKey, previous, request)
	response := model.VPNPeerProvisionResponse{
		Overview: normalizeVPNOverviewCollections(overview), ClientConfig: clientConfig,
		FileName: safeVPNClientFileName(request.ID), OneTime: true,
	}
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
	recordVPNAudit(h.audit, r, "vpn.wireguard.peer.provision", "success", map[string]any{
		"peer_id": request.ID, "mode": request.Mode, "access_networks": len(request.AccessNetworks),
		"remote_networks": len(request.RemoteNetworks), "internet_access": request.InternetAccess,
	})
	writeJSON(w, http.StatusCreated, response)
}

func normalizeVPNPeerMode(mode string, ownedNetworks []string) string {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "remote_access" || mode == "site_to_site" {
		return mode
	}
	for _, raw := range ownedNetworks {
		if prefix, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil && prefix.Bits() < prefix.Addr().BitLen() {
			return "site_to_site"
		}
	}
	return "remote_access"
}

func validVPNPeerMode(mode string) bool {
	mode = strings.ToLower(strings.TrimSpace(mode))
	return mode == "" || mode == "remote_access" || mode == "site_to_site"
}

func vpnNetworkListsOverlap(left, right []string) bool {
	for _, leftRaw := range left {
		leftPrefix, leftErr := netip.ParsePrefix(leftRaw)
		if leftErr != nil {
			continue
		}
		for _, rightRaw := range right {
			rightPrefix, rightErr := netip.ParsePrefix(rightRaw)
			if rightErr == nil && (leftPrefix.Contains(rightPrefix.Addr()) || rightPrefix.Contains(leftPrefix.Addr())) {
				return true
			}
		}
	}
	return false
}

func normalizeVPNAccessNetworks(values []string) ([]string, error) {
	if len(values) > 32 {
		return nil, fmt.Errorf("a client accepts at most 32 LAN/VLAN networks")
	}
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, raw := range values {
		raw = strings.TrimSpace(raw)
		prefix, err := netip.ParsePrefix(raw)
		if err != nil || !prefix.Addr().Is4() || !prefix.Addr().IsGlobalUnicast() || prefix.Bits() == 0 {
			return nil, fmt.Errorf("invalid IPv4 LAN/VLAN network %q", raw)
		}
		canonical := prefix.Masked().String()
		if _, exists := seen[canonical]; exists {
			continue
		}
		seen[canonical] = struct{}{}
		result = append(result, canonical)
	}
	sort.Strings(result)
	return result, nil
}

func vpnClientAddressBelongsToTunnel(client netip.Prefix, serverAddresses []string) bool {
	for _, raw := range serverAddresses {
		server, err := netip.ParsePrefix(raw)
		if err != nil || !server.Addr().Is4() || server.Addr() == client.Addr() {
			continue
		}
		if server.Masked().Contains(client.Addr()) {
			return true
		}
	}
	return false
}

func renderVPNClientConfig(privateKey, serverPublicKey string, config model.WireGuardConfig, request model.VPNPeerProvisionRequest) string {
	allowed := []string{}
	if request.InternetAccess {
		allowed = []string{"0.0.0.0/0"}
	} else {
		for _, raw := range config.Addresses {
			if prefix, err := netip.ParsePrefix(raw); err == nil && prefix.Addr().Is4() {
				allowed = append(allowed, netip.PrefixFrom(prefix.Addr(), prefix.Addr().BitLen()).String())
			}
		}
		allowed = append(allowed, request.AccessNetworks...)
		allowed = uniqueVPNStrings(allowed)
	}
	var output strings.Builder
	output.WriteString("# Gerado uma única vez pelo SECENTRAL. Proteja este arquivo.\n")
	if request.Mode == "site_to_site" {
		output.WriteString("# Perfil de filial roteada. Ative o encaminhamento IP no gateway remoto.\n")
		output.WriteString("# Redes pertencentes a esta filial: " + strings.Join(request.RemoteNetworks, ", ") + "\n")
	}
	output.WriteString("[Interface]\n")
	output.WriteString("PrivateKey = " + privateKey + "\n")
	output.WriteString("Address = " + request.Address + "\n")
	clientDNS := make([]string, 0, len(config.DNS))
	for _, raw := range config.DNS {
		if address, err := netip.ParseAddr(raw); err == nil && address.Is4() {
			clientDNS = append(clientDNS, raw)
		}
	}
	if len(clientDNS) > 0 {
		output.WriteString("DNS = " + strings.Join(clientDNS, ", ") + "\n")
	}
	output.WriteString("\n[Peer]\n")
	output.WriteString("PublicKey = " + serverPublicKey + "\n")
	output.WriteString("Endpoint = " + config.PublicEndpoint + "\n")
	output.WriteString("AllowedIPs = " + strings.Join(allowed, ", ") + "\n")
	if request.PersistentKeepalive > 0 {
		fmt.Fprintf(&output, "PersistentKeepalive = %d\n", request.PersistentKeepalive)
	}
	return output.String()
}

func uniqueVPNStrings(values []string) []string {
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

func safeVPNClientFileName(id string) string {
	return "secentral-" + id + ".conf"
}

func vpnRouteCount(config model.WireGuardConfig) int {
	count := 0
	for _, peer := range config.Peers {
		count += len(peer.AllowedIPs)
	}
	return count
}

func recordVPNAudit(store SettingsAuditStore, r *http.Request, action, outcome string, details map[string]any) {
	if store == nil {
		return
	}
	claims, _ := auth.ClaimsFromContext(r.Context())
	event := SettingsAuditEvent{
		Timestamp:  time.Now().UTC(),
		RequestID:  requestaudit.RequestID(r.Context()),
		Action:     action,
		TargetType: "vpn",
		TargetID:   "secentral-wg0",
		ClientIP:   requestClientIP(r),
		Outcome:    outcome,
		Details:    details,
	}
	if claims != nil {
		event.ActorID = claims.Subject
		event.ActorUsername = claims.Username
	}
	if event.Details == nil {
		event.Details = map[string]any{}
	}
	if err := store.RecordSettingsAudit(event); err != nil {
		slog.Warn("record VPN audit", "action", action, "err", err)
	}
}

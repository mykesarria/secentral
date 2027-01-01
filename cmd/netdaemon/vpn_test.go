package main

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secentral/secentral/internal/model"
)

func wireGuardTestKey(fill byte) string {
	return base64.StdEncoding.EncodeToString(bytesOf(fill, 32))
}

func bytesOf(value byte, size int) []byte {
	data := make([]byte, size)
	for index := range data {
		data[index] = value
	}
	return data
}

func validWireGuardTestConfig() model.WireGuardConfig {
	return model.WireGuardConfig{
		Backend:       wireGuardBackend,
		InterfaceName: wireGuardInterface,
		Addresses:     []string{"10.44.0.1/24", "fd44::1/64"},
		ListenPort:    51820,
		MTU:           1420,
		Peers: []model.WireGuardPeer{{
			ID: "branch-1", Name: "Branch 1", Mode: "remote_access", PublicKey: wireGuardTestKey(2),
			Endpoint: "vpn.example.test:51820", AllowedIPs: []string{"10.80.0.0/24"}, PersistentKeepalive: 25,
		}},
	}
}

func TestWireGuardStringListKeepsEmptyJSONCollectionsNonNil(t *testing.T) {
	if values := wireGuardStringList(nil); values == nil || len(values) != 0 {
		t.Fatalf("nil input must become an empty collection, got %#v", values)
	}
	original := []string{"10.44.0.1/24"}
	cloned := wireGuardStringList(original)
	original[0] = "changed"
	if cloned[0] != "10.44.0.1/24" {
		t.Fatal("WireGuard runtime projection must not alias desired-state slices")
	}
}

func TestValidateWireGuardConfigGuardsManagementDefaultRoutes(t *testing.T) {
	config := validWireGuardTestConfig()
	config.Peers[0].AllowedIPs = []string{"0.0.0.0/0"}
	if err := validateWireGuardConfig(config); err == nil || !strings.Contains(err.Error(), "administrative access") {
		t.Fatalf("default route must fail with the management guard, got %v", err)
	}
	config = validWireGuardTestConfig()
	config.Peers[0].AllowedIPs = []string{"::/0"}
	if err := validateWireGuardConfig(config); err == nil {
		t.Fatal("IPv6 default route must be rejected")
	}
}

func TestValidateWireGuardConfigRejectsOverlappingPeerRoutes(t *testing.T) {
	config := validWireGuardTestConfig()
	config.Peers = append(config.Peers, model.WireGuardPeer{
		ID: "branch-2", Name: "Branch 2", PublicKey: wireGuardTestKey(3), AllowedIPs: []string{"10.80.0.128/25"},
	})
	if err := validateWireGuardConfig(config); err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Fatalf("overlapping routes must be rejected, got %v", err)
	}
}

func TestValidateWireGuardConfigRequiresMatchingPublicEndpointPort(t *testing.T) {
	config := validWireGuardTestConfig()
	config.Enabled = true
	config.PublicEndpoint = "vpn.example.test:51821"
	if err := validateWireGuardConfig(config); err == nil || !strings.Contains(err.Error(), "must match") {
		t.Fatalf("mismatched public/listen ports were accepted: %v", err)
	}
	config.PublicEndpoint = "vpn.example.test:51820"
	if err := validateWireGuardConfig(config); err != nil {
		t.Fatalf("matching public endpoint was rejected: %v", err)
	}
}

func TestWireGuardFirewallPolicyRequiresGatewayForRoutedAccess(t *testing.T) {
	config := validWireGuardTestConfig()
	config.Peers[0].AccessNetworks = []string{"10.77.20.0/24"}
	host := &Dispatcher{cfg: Config{Mode: model.ModeHost, Iface: "eth0"}}
	if _, err := host.wireGuardFirewallPolicy(config, true); err == nil || !strings.Contains(err.Error(), "Gateway") {
		t.Fatalf("Host mode accepted routed VPN access: %v", err)
	}
	gateway := &Dispatcher{cfg: Config{Mode: model.ModeGateway, WANIface: "wan0", LANIface: "lan0"}}
	policy, err := gateway.wireGuardFirewallPolicy(config, true)
	if err != nil {
		t.Fatal(err)
	}
	if !policy.Enabled || policy.IngressInterface != "wan0" || len(policy.Peers) != 1 ||
		len(policy.Peers[0].Destinations) != 1 || policy.Peers[0].Destinations[0] != "10.77.20.0/24" {
		t.Fatalf("unexpected routed VPN policy: %+v", policy)
	}
}

func TestWireGuardSiteToSitePolicyIsExplicitAndSymmetric(t *testing.T) {
	config := validWireGuardTestConfig()
	config.Peers[0].Mode = "site_to_site"
	config.Peers[0].AllowedIPs = []string{"10.44.0.2/32", "10.80.0.0/24"}
	config.Peers[0].AccessNetworks = []string{"192.168.10.0/24", "192.168.20.0/24"}
	gateway := &Dispatcher{cfg: Config{Mode: model.ModeGateway, WANIface: "wan0", LANIface: "lan0"}}
	policy, err := gateway.wireGuardFirewallPolicy(config, true)
	if err != nil {
		t.Fatal(err)
	}
	peer := policy.Peers[0]
	if peer.Mode != "site_to_site" || len(peer.SourceNetworks) != 2 || len(peer.Destinations) != 2 || peer.InternetAccess {
		t.Fatalf("site-to-site routing intent was lost: %+v", peer)
	}
	config.Peers[0].InternetAccess = true
	if err := validateWireGuardConfig(config); err == nil || !strings.Contains(err.Error(), "site-to-site") {
		t.Fatalf("site-to-site Internet ambiguity was accepted: %v", err)
	}
}

func TestRoutedVPNNetworksExtendProtectedConnectionScope(t *testing.T) {
	dispatcher := &Dispatcher{
		cfg: Config{Mode: model.ModeGateway, WANIface: "wan0", LANIface: "lan0"},
		vpnFirewallPolicy: model.VPNFirewallPolicy{
			Enabled: true, InterfaceName: wireGuardInterface,
			Peers: []model.VPNFirewallPeerPolicy{{Mode: "site_to_site",
				SourceNetworks: []string{"10.44.0.2/32", "10.80.0.0/24"},
				Destinations:   []string{"192.168.10.0/24"}}},
		},
	}
	interfaces := dispatcher.connectionInternalInterfaces()
	if !slices.Contains(interfaces, wireGuardInterface) {
		t.Fatalf("WireGuard interface missing from protected scope: %v", interfaces)
	}
	cidrs := dispatcher.connectionInternalCIDRs()
	if len(cidrs) != 2 || cidrs[0] != "10.44.0.2/32" || cidrs[1] != "10.80.0.0/24" {
		t.Fatalf("unexpected protected VPN prefixes: %v", cidrs)
	}
}

func TestValidateWireGuardConfigRejectsNonCanonicalAccessNetwork(t *testing.T) {
	config := validWireGuardTestConfig()
	config.Peers[0].AccessNetworks = []string{"10.77.20.1/24"}
	if err := validateWireGuardConfig(config); err == nil || !strings.Contains(err.Error(), "LAN/VLAN") {
		t.Fatalf("host address was accepted as an access-network prefix: %v", err)
	}
}

func TestValidateWireGuardConfigRejectsNonUnicastPeerNetworks(t *testing.T) {
	config := validWireGuardTestConfig()
	config.Peers[0].AllowedIPs = []string{"127.0.0.0/8"}
	if err := validateWireGuardConfig(config); err == nil || !strings.Contains(err.Error(), "not unicast") {
		t.Fatalf("loopback peer ownership was accepted: %v", err)
	}
}

func TestRenderWireGuardConfigKeepsOnlyManagedPublicPeerMaterial(t *testing.T) {
	config := validWireGuardTestConfig()
	privateKey := wireGuardTestKey(1)
	rendered, err := renderWireGuardConfig(config, privateKey)
	if err != nil {
		t.Fatalf("renderWireGuardConfig: %v", err)
	}
	text := string(rendered)
	for _, expected := range []string{
		"# Managed by SECENTRAL.", "[Interface]", "PrivateKey = " + privateKey,
		"Address = 10.44.0.1/24, fd44::1/64", "SaveConfig = false", "# SECENTRAL peer branch-1",
		"PublicKey = " + config.Peers[0].PublicKey, "AllowedIPs = 10.80.0.0/24", "PersistentKeepalive = 25",
	} {
		if !strings.Contains(text, expected) {
			t.Fatalf("rendered config missing %q:\n%s", expected, text)
		}
	}
	if extracted, ok := wireGuardPrivateKey(rendered); !ok || extracted != privateKey {
		t.Fatal("managed private identity was not recovered from its root-only configuration")
	}
}

func TestParseWireGuardDumpNeverProjectsPrivateKeys(t *testing.T) {
	now := time.Date(2026, 8, 24, 16, 0, 0, 0, time.UTC)
	privateKey := wireGuardTestKey(1)
	publicKey := wireGuardTestKey(2)
	peerKey := wireGuardTestKey(3)
	output := strings.Join([]string{
		strings.Join([]string{privateKey, publicKey, "51820", "off"}, "\t"),
		strings.Join([]string{peerKey, "(none)", "198.51.100.20:51820", "10.80.0.0/24", "1787587140", "4096", "8192", "25"}, "\t"),
	}, "\n")
	dump, err := parseWireGuardDump(output, now)
	if err != nil {
		t.Fatalf("parseWireGuardDump: %v", err)
	}
	if dump.publicKey != publicKey || dump.listenPort != 51820 {
		t.Fatalf("unexpected interface projection: %+v", dump)
	}
	peer := dump.peers[peerKey]
	if !peer.Connected || peer.ReceiveBytes != 4096 || peer.TransmitBytes != 8192 {
		t.Fatalf("unexpected peer runtime: %+v", peer)
	}
	if strings.Contains(dump.publicKey, privateKey) || peer.PublicKey == privateKey {
		t.Fatal("private identity leaked into the sanitized runtime projection")
	}
}

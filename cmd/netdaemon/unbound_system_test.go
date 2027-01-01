package main

import (
	"os"
	"testing"

	"github.com/secentral/secentral/internal/model"
)

func TestResolvedLinkRoutesToLocalUnbound(t *testing.T) {
	dns := "Global:\nLink 2 (enp1s0): 127.0.0.1\nLink 3 (virbr0): 192.168.122.1\n"
	domains := "Global:\nLink 2 (enp1s0): ~.\nLink 3 (virbr0): lan\n"
	if !resolvedLinkRoutesToLocalUnbound(dns, domains, "enp1s0") {
		t.Fatal("expected enp1s0 to route all DNS through local Unbound")
	}
}

func TestResolvedLinkRejectsExternalPerLinkDNS(t *testing.T) {
	dns := "Global:\nLink 2 (enp1s0): 192.168.122.1\n"
	domains := "Global:\nLink 2 (enp1s0): ~.\n"
	if resolvedLinkRoutesToLocalUnbound(dns, domains, "enp1s0") {
		t.Fatal("external per-link DNS must not be accepted as local Unbound routing")
	}
}

func TestResolvedLinkRequiresRouteAllDomain(t *testing.T) {
	dns := "Global:\nLink 2 (enp1s0): 127.0.0.1\n"
	domains := "Global:\nLink 2 (enp1s0): lan\n"
	if resolvedLinkRoutesToLocalUnbound(dns, domains, "enp1s0") {
		t.Fatal("local DNS without the ~. route must not pass verification")
	}
}

func TestResolverOwnershipMode(t *testing.T) {
	stateDir := t.TempDir()
	if got := resolverOwnershipMode(stateDir); got != "" {
		t.Fatalf("missing marker mode = %q, want empty", got)
	}
	_, marker := resolverStatePaths(stateDir)
	if err := os.WriteFile(marker, []byte("networkmanager\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := resolverOwnershipMode(stateDir); got != networkManagerResolverMode {
		t.Fatalf("marker mode = %q, want %q", got, networkManagerResolverMode)
	}
}

func TestLoadNetworkManagerDNSStateStrict(t *testing.T) {
	stateDir := t.TempDir()
	path := networkManagerStatePath(stateDir)
	payload := `{"interface":"enp1s0","connection_uuid":"11111111-2222-3333-4444-555555555555","ipv4_dns":"192.0.2.53","ipv4_ignore_auto_dns":"no"}`
	if err := os.WriteFile(path, []byte(payload), 0600); err != nil {
		t.Fatal(err)
	}
	state, err := loadNetworkManagerDNSState(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if state.Interface != "enp1s0" || state.IPv4DNS != "192.0.2.53" || state.IPv4IgnoreAutoDNS != "no" {
		t.Fatalf("unexpected state: %+v", state)
	}

	bad := `{"interface":"enp1s0","connection_uuid":"uuid","unexpected":true}`
	if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadNetworkManagerDNSState(stateDir); err == nil {
		t.Fatal("unknown NetworkManager state field was accepted")
	}
}

func TestDesiredDNSFirewallPolicyTracksGatewayAntiBypassAndDoTLAN(t *testing.T) {
	gateway := &Dispatcher{cfg: Config{Mode: model.ModeGateway}}
	policy := gateway.desiredDNSFirewallPolicy(map[string]string{
		"block_dns_bypass": "true",
		"dot_lan_enabled":  "true",
	})
	if !policy.AntiBypass || !policy.DoTLAN {
		t.Fatalf("Gateway DNS policy = %+v, want anti-bypass and DoT LAN", policy)
	}
	policy = gateway.desiredDNSFirewallPolicy(map[string]string{"block_dns_bypass": "false"})
	if policy.AntiBypass || policy.DoTLAN {
		t.Fatal("disabled anti-bypass setting was selected")
	}
	host := &Dispatcher{cfg: Config{Mode: model.ModeHost}}
	policy = host.desiredDNSFirewallPolicy(map[string]string{
		"block_dns_bypass": "true",
		"dot_lan_enabled":  "true",
	})
	if policy.AntiBypass {
		t.Fatal("Host mode must not install Gateway forwarding policy")
	}
	if policy.DoTLAN {
		t.Fatal("Host mode must not expose the Gateway LAN DoT listener")
	}
}

package netlink

// These tests load the generated policy into a real nftables instance. They
// never touch the host firewall: run them inside a throwaway network namespace.
//
//	make test-nftables

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	vnl "github.com/vishvananda/netlink"

	"github.com/secentral/secentral/internal/model"
)

const testVPNIface = "secentral-wg0"

func newKernelGateway(t *testing.T) *FirewallManager {
	t.Helper()
	if os.Getenv("SECENTRAL_TEST_NFTABLES") != "1" {
		t.Skip("requires an isolated network namespace; run make test-nftables")
	}
	// Refuse to run where a real network exists, even if the variable leaks.
	links, err := vnl.LinkList()
	if err != nil {
		t.Fatal(err)
	}
	for _, link := range links {
		if link.Type() != "dummy" && link.Attrs().Name != "lo" {
			t.Fatalf("refusing to alter nftables: %s is not a test interface", link.Attrs().Name)
		}
	}
	for _, name := range []string{"wan0", "lan0", "vlan20", "guest30"} {
		if _, err := net.InterfaceByName(name); err == nil {
			continue
		}
		attrs := vnl.NewLinkAttrs()
		attrs.Name = name
		if err := vnl.LinkAdd(&vnl.Dummy{LinkAttrs: attrs}); err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
	}

	conn, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	conn.FlushRuleset()
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
	fm, err := NewFirewallManager("wan0", "lan0", model.ModeGateway)
	if err != nil {
		t.Fatal(err)
	}
	// Same order as production: fail-closed bootstrap, then desired state.
	if err := fm.ApplySafeMode(); err != nil {
		t.Fatal(err)
	}
	if err := fm.ApplyRules(context.Background(), json.RawMessage(`[]`)); err != nil {
		t.Fatal(err)
	}
	return fm
}

// interfaceMatches evaluates only the iifname/oifname conditions of a rule.
func interfaceMatches(rule *nftables.Rule, iif, oif string) bool {
	var loaded string
	for _, item := range rule.Exprs {
		switch value := item.(type) {
		case *expr.Meta:
			loaded = ""
			if value.Key == expr.MetaKeyIIFNAME {
				loaded = iif
			} else if value.Key == expr.MetaKeyOIFNAME {
				loaded = oif
			}
		case *expr.Payload:
			loaded = ""
		case *expr.Cmp:
			if loaded == "" {
				continue
			}
			equal := bytes.Equal(value.Data, ifaceBytes(loaded))
			if (value.Op == expr.CmpOpEq && !equal) || (value.Op == expr.CmpOpNeq && equal) {
				return false
			}
		}
	}
	return true
}

func rulesFor(t *testing.T, chain, iif, oif string) []*nftables.Rule {
	t.Helper()
	conn, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: "secentral"}
	rules, err := conn.GetRules(table, &nftables.Chain{Name: chain, Table: table})
	if err != nil {
		t.Fatalf("read chain %s: %v", chain, err)
	}
	var matching []*nftables.Rule
	for _, rule := range rules {
		if interfaceMatches(rule, iif, oif) {
			matching = append(matching, rule)
		}
	}
	return matching
}

func comparesData(rule *nftables.Rule, data []byte) bool {
	for _, item := range rule.Exprs {
		if value, ok := item.(*expr.Cmp); ok && bytes.Equal(value.Data, data) {
			return true
		}
	}
	return false
}

func vpnPolicy(peer model.VPNFirewallPeerPolicy) model.VPNFirewallPolicy {
	return model.VPNFirewallPolicy{
		Enabled: true, InterfaceName: testVPNIface, IngressInterface: "wan0", ListenPort: 51820,
		Peers: []model.VPNFirewallPeerPolicy{peer},
	}
}

func assertVPNStatusReady(t *testing.T, fm *FirewallManager, policy model.VPNFirewallPolicy) {
	t.Helper()
	if ready, err := fm.VPNPolicyStatus(policy); err != nil || !ready {
		t.Fatalf("applied VPN policy reported ready=%v err=%v", ready, err)
	}
}

func TestKernelVPNInternetPeerReachesOnlyWAN(t *testing.T) {
	fm := newKernelGateway(t)
	policy := vpnPolicy(model.VPNFirewallPeerPolicy{
		ID: "phone", Mode: "remote_access", SourceNetworks: []string{"10.44.0.2/32"}, InternetAccess: true,
	})
	if err := fm.ApplyVPNPolicy(policy); err != nil {
		t.Fatal(err)
	}
	if len(rulesFor(t, vpnForwardChainName, testVPNIface, "wan0")) == 0 {
		t.Fatal("Internet peer cannot leave through the WAN")
	}
	for _, internal := range []string{"lan0", "vlan20"} {
		if len(rulesFor(t, vpnForwardChainName, testVPNIface, internal)) != 0 {
			t.Fatalf("Internet-only peer can reach internal interface %s", internal)
		}
	}
	assertVPNStatusReady(t, fm, policy)
}

func TestKernelVPNInternetPeerKeepsSelectedNetworks(t *testing.T) {
	fm := newKernelGateway(t)
	policy := vpnPolicy(model.VPNFirewallPeerPolicy{
		ID: "laptop", Mode: "remote_access", SourceNetworks: []string{"10.44.0.3/32"},
		Destinations: []string{"10.77.20.0/24"}, InternetAccess: true,
	})
	if err := fm.ApplyVPNPolicy(policy); err != nil {
		t.Fatal(err)
	}
	internal := rulesFor(t, vpnForwardChainName, testVPNIface, "vlan20")
	if len(internal) != 1 || !comparesData(internal[0], []byte{10, 77, 20, 0}) {
		t.Fatalf("internal access must be exactly the selected network; rules=%d", len(internal))
	}
	assertVPNStatusReady(t, fm, policy)
}

func TestKernelPortForwardReachesVLANHost(t *testing.T) {
	fm := newKernelGateway(t)
	payload := json.RawMessage(`[{"id":"cam","protocol":"tcp","interface":"wan0","ext_port":"8080","int_ip":"10.20.0.5","int_port":"80","enabled":true}]`)
	if err := fm.ApplyNAT(context.Background(), payload); err != nil {
		t.Fatal(err)
	}
	for _, internal := range []string{"lan0", "vlan20"} {
		if len(rulesFor(t, natForwardChainName, "wan0", internal)) != 1 {
			t.Fatalf("port forward to a host behind %s is not accepted", internal)
		}
	}
	if len(rulesFor(t, natForwardChainName, "wan0", "wan0")) != 0 {
		t.Fatal("port forward may not bounce traffic back out of the WAN")
	}
	if len(rulesFor(t, natForwardChainName, "guest30", "vlan20")) != 0 {
		t.Fatal("port forward opened lateral access from another internal network")
	}
}

func assertDNSAntiBypass(t *testing.T, fm *FirewallManager, enforced, untouched []string) {
	t.Helper()
	for _, name := range enforced {
		if count := len(rulesFor(t, dnsRedirectChainName, name, "")); count != 2 {
			t.Fatalf("%s: plain DNS redirect rules=%d want=2 (TCP/UDP)", name, count)
		}
		if count := len(rulesFor(t, dnsForwardChainName, name, "wan0")); count != 8 {
			t.Fatalf("%s: external DoT rules=%d want=8 (log+drop x TCP/UDP x IPv4/IPv6)", name, count)
		}
	}
	for _, name := range untouched {
		if len(rulesFor(t, dnsRedirectChainName, name, ""))+len(rulesFor(t, dnsForwardChainName, name, "wan0")) != 0 {
			t.Fatalf("%s has no local DNS service and must not be redirected", name)
		}
	}
	if ready, err := fm.DNSPolicyStatus(); err != nil || !ready {
		t.Fatalf("anti-bypass status ready=%v err=%v", ready, err)
	}
}

func applyInternalNetworks(t *testing.T, fm *FirewallManager, names ...string) {
	t.Helper()
	if err := fm.ApplyInternalNetworkPolicy(model.InternalNetworkFirewallPolicy{Enabled: len(names) > 0, Interfaces: names}); err != nil {
		t.Fatal(err)
	}
}

func TestKernelDNSAntiBypassCoversVLANs(t *testing.T) {
	fm := newKernelGateway(t)
	applyInternalNetworks(t, fm, "lan0", "vlan20")
	if err := fm.ApplyDNSPolicy(model.DNSFirewallPolicy{AntiBypass: true}); err != nil {
		t.Fatal(err)
	}
	assertDNSAntiBypass(t, fm, []string{"lan0", "vlan20"}, []string{"guest30", "wan0"})
}

func TestKernelDNSAntiBypassFollowsNetworkChanges(t *testing.T) {
	fm := newKernelGateway(t)
	if err := fm.ApplyDNSPolicy(model.DNSFirewallPolicy{AntiBypass: true, DoTLAN: true}); err != nil {
		t.Fatal(err)
	}
	assertDNSAntiBypass(t, fm, []string{"lan0"}, []string{"vlan20", "guest30"})

	applyInternalNetworks(t, fm, "lan0", "vlan20")
	assertDNSAntiBypass(t, fm, []string{"lan0", "vlan20"}, []string{"guest30"})

	applyInternalNetworks(t, fm, "lan0", "guest30")
	assertDNSAntiBypass(t, fm, []string{"lan0", "guest30"}, []string{"vlan20"})

	applyInternalNetworks(t, fm)
	assertDNSAntiBypass(t, fm, []string{"lan0"}, []string{"vlan20", "guest30"})
	if ready, err := fm.DNSDoTLANPolicyStatus(); err != nil || !ready {
		t.Fatalf("network change lost the DoT LAN permission: ready=%v err=%v", ready, err)
	}
}

func TestKernelNetworkChangeDoesNotEnableDNSAntiBypass(t *testing.T) {
	fm := newKernelGateway(t)
	applyInternalNetworks(t, fm, "lan0", "vlan20")
	if len(rulesFor(t, dnsRedirectChainName, "vlan20", "")) != 0 {
		t.Fatal("DNS redirect was enabled without the operator asking for it")
	}
}

// An upgraded daemon preserves live rules written by the previous version, in
// which only the main LAN was enforced. Status must report that as not ready so
// the periodic reconciliation repairs it.
func TestKernelDNSStatusDetectsUncoveredVLAN(t *testing.T) {
	fm := newKernelGateway(t)
	if err := fm.ApplyDNSPolicy(model.DNSFirewallPolicy{AntiBypass: true}); err != nil {
		t.Fatal(err)
	}
	conn, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: "secentral"}
	conn.AddRule(&nftables.Rule{Table: table, Chain: &nftables.Chain{Name: internalInputChainName, Table: table}, Exprs: []expr.Any{
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifaceBytes("vlan20")},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}})
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
	if ready, err := fm.DNSPolicyStatus(); err != nil || ready {
		t.Fatalf("status must expose the uncovered VLAN: ready=%v err=%v", ready, err)
	}
}

// Previous releases authorized Internet peers to every destination with the
// same number of rules used today. Counting alone would accept that state.
func TestKernelVPNStatusRejectsUnrestrictedInternetRule(t *testing.T) {
	fm := newKernelGateway(t)
	policy := vpnPolicy(model.VPNFirewallPeerPolicy{
		ID: "phone", Mode: "remote_access", SourceNetworks: []string{"10.44.0.2/32"}, InternetAccess: true,
	})
	if err := fm.ApplyVPNPolicy(policy); err != nil {
		t.Fatal(err)
	}
	conn, err := nftables.New()
	if err != nil {
		t.Fatal(err)
	}
	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: "secentral"}
	chain := &nftables.Chain{Name: vpnForwardChainName, Table: table}
	conn.FlushChain(chain)
	conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: []expr.Any{
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifaceBytes(testVPNIface)},
		&expr.Verdict{Kind: expr.VerdictAccept},
	}})
	if err := conn.Flush(); err != nil {
		t.Fatal(err)
	}
	if ready, err := fm.VPNPolicyStatus(policy); err != nil || ready {
		t.Fatalf("unrestricted VPN rule was reported as ready: ready=%v err=%v", ready, err)
	}
}

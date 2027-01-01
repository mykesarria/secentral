package netlink

import (
	"net"
	"strings"
	"testing"

	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"github.com/secentral/secentral/internal/model"
)

func TestSystemLoopbackIsNotAnyAnyAccept(t *testing.T) {
	variants, err := buildRuleVariants(FirewallRule{
		Chain:       "input",
		Action:      "pass",
		SystemMatch: "loopback",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(variants) != 1 || len(variants[0]) != 4 {
		t.Fatalf("unexpected loopback expressions: %#v", variants)
	}
	if _, ok := variants[0][0].(*expr.Meta); !ok {
		t.Fatalf("first expression must match the input interface, got %T", variants[0][0])
	}
	if _, ok := variants[0][1].(*expr.Cmp); !ok {
		t.Fatalf("second expression must compare interface lo, got %T", variants[0][1])
	}
}

func TestEstablishedRuleContainsConntrackMatch(t *testing.T) {
	variants, err := buildRuleVariants(FirewallRule{
		Chain:       "input",
		Action:      "pass",
		SystemMatch: "established_related",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := variants[0][0].(*expr.Ct); !ok {
		t.Fatalf("first expression must read conntrack state, got %T", variants[0][0])
	}
}

func TestTCPUDPAndPortListExpandToSeparateRules(t *testing.T) {
	variants, err := buildRuleVariants(FirewallRule{
		Chain:    "input",
		Family:   "ipv4",
		Protocol: "tcp/udp",
		SrcAddr:  "any",
		DstAddr:  "any",
		DstPort:  "53,853",
		Action:   "pass",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(variants) != 4 {
		t.Fatalf("expected 4 variants (2 protocols x 2 ports), got %d", len(variants))
	}
}

func TestCIDRUsesMask(t *testing.T) {
	variants, err := buildRuleVariants(FirewallRule{
		Chain:    "input",
		Protocol: "tcp",
		SrcAddr:  "192.168.10.0/24",
		DstAddr:  "any",
		Action:   "drop",
	})
	if err != nil {
		t.Fatal(err)
	}
	foundMask := false
	for _, expression := range variants[0] {
		if _, ok := expression.(*expr.Bitwise); ok {
			foundMask = true
		}
	}
	if !foundMask {
		t.Fatal("CIDR rule did not include a network mask")
	}
}

func TestIPv6CIDRUsesIPv6HeaderAndMask(t *testing.T) {
	variants, err := buildRuleVariants(FirewallRule{
		Chain:    "input",
		Family:   "ipv6",
		Protocol: "tcp",
		SrcAddr:  "2001:db8::/32",
		DstAddr:  "any",
		Action:   "drop",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(variants) != 1 {
		t.Fatalf("variants=%d want=1", len(variants))
	}
	var foundIPv6Payload, foundMask bool
	for _, expression := range variants[0] {
		switch item := expression.(type) {
		case *expr.Payload:
			if item.Offset == 8 && item.Len == 16 {
				foundIPv6Payload = true
			}
		case *expr.Bitwise:
			if item.Len == 16 {
				foundMask = true
			}
		}
	}
	if !foundIPv6Payload || !foundMask {
		t.Fatalf("IPv6 rule lacks header/mask expressions: %#v", variants[0])
	}
}

func TestDualStackICMPBuildsICMPAndICMPv6Variants(t *testing.T) {
	variants, err := buildRuleVariants(FirewallRule{
		Chain:    "input",
		Family:   "any",
		Protocol: "icmp",
		SrcAddr:  "any",
		DstAddr:  "any",
		Action:   "pass",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(variants) != 2 {
		t.Fatalf("variants=%d want=2", len(variants))
	}
	protocols := map[byte]bool{}
	for _, variant := range variants {
		for _, expression := range variant {
			cmp, ok := expression.(*expr.Cmp)
			if ok && len(cmp.Data) == 1 && (cmp.Data[0] == 1 || cmp.Data[0] == 58) {
				protocols[cmp.Data[0]] = true
			}
		}
	}
	if !protocols[1] || !protocols[58] {
		t.Fatalf("protocol variants=%v want ICMP(1) and ICMPv6(58)", protocols)
	}
}

func TestRuleRejectsMixedAddressFamilies(t *testing.T) {
	_, err := buildRuleVariants(FirewallRule{
		Chain:    "forward",
		Family:   "any",
		Protocol: "tcp",
		SrcAddr:  "192.0.2.10",
		DstAddr:  "2001:db8::10",
		Action:   "drop",
	})
	if err == nil {
		t.Fatal("mixed IPv4/IPv6 addresses were accepted")
	}
}

func TestIPv4CIDRsToSetElementsCompactsRanges(t *testing.T) {
	elements, err := ipv4CIDRsToSetElements([]string{
		"192.0.2.0/25",
		"192.0.2.128/25",
		"192.0.2.25",
		"198.51.100.0/24",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(elements) != 4 {
		t.Fatalf("elements=%d want=4: %#v", len(elements), elements)
	}
	if got := net.IP(elements[0].Key).String(); got != "192.0.2.0" || elements[0].IntervalEnd {
		t.Fatalf("first=%s end=%v", got, elements[0].IntervalEnd)
	}
	if got := net.IP(elements[1].Key).String(); got != "192.0.3.0" || !elements[1].IntervalEnd {
		t.Fatalf("second=%s end=%v", got, elements[1].IntervalEnd)
	}
	if got := net.IP(elements[2].Key).String(); got != "198.51.100.0" || elements[2].IntervalEnd {
		t.Fatalf("third=%s end=%v", got, elements[2].IntervalEnd)
	}
	if got := net.IP(elements[3].Key).String(); got != "198.51.101.0" || !elements[3].IntervalEnd {
		t.Fatalf("fourth=%s end=%v", got, elements[3].IntervalEnd)
	}
}

func TestIPv4CIDRsToSetElementsSupportsTerminalFireHOLRange(t *testing.T) {
	elements, err := ipv4CIDRsToSetElements([]string{"224.0.0.0/3"})
	if err != nil {
		t.Fatal(err)
	}
	if len(elements) != 1 {
		t.Fatalf("elements=%d want=1: %#v", len(elements), elements)
	}
	if got := net.IP(elements[0].Key).String(); got != "224.0.0.0" {
		t.Fatalf("start=%s want=224.0.0.0", got)
	}
	if got := net.IP(elements[0].KeyEnd).String(); got != "255.255.255.255" {
		t.Fatalf("end=%s want=255.255.255.255", got)
	}
	if elements[0].IntervalEnd {
		t.Fatal("terminal native range was marked as an exclusive interval end")
	}
}

func TestIPv6CIDRsToSetElementsSupportsTerminalRange(t *testing.T) {
	elements, err := ipv6CIDRsToSetElements([]string{"ffff::/16"})
	if err != nil {
		t.Fatal(err)
	}
	if len(elements) != 1 {
		t.Fatalf("elements=%d want=1: %#v", len(elements), elements)
	}
	if got := net.IP(elements[0].Key).String(); got != "ffff::" {
		t.Fatalf("start=%s want=ffff::", got)
	}
	if got := net.IP(elements[0].KeyEnd).String(); got != "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" {
		t.Fatalf("end=%s want=max IPv6", got)
	}
}

func TestIPv4CIDRsToSetElementsRejectsWholeInternet(t *testing.T) {
	if _, err := ipv4CIDRsToSetElements([]string{"0.0.0.0/0"}); err == nil {
		t.Fatal("0.0.0.0/0 was accepted")
	}
}

func TestIPv4CIDRsToSetElementsIgnoresIPv6(t *testing.T) {
	elements, err := ipv4CIDRsToSetElements([]string{"2001:db8::/32"})
	if err != nil {
		t.Fatal(err)
	}
	if len(elements) != 0 {
		t.Fatalf("elements=%v", elements)
	}
}

func TestIPv6CIDRsToSetElementsCompactsRanges(t *testing.T) {
	elements, err := ipv6CIDRsToSetElements([]string{
		"2001:db8::/127",
		"2001:db8::2/127",
		"2001:db8:1::/64",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(elements) != 4 {
		t.Fatalf("elements=%d want=4: %#v", len(elements), elements)
	}
	if got := net.IP(elements[0].Key).String(); got != "2001:db8::" || elements[0].IntervalEnd {
		t.Fatalf("first=%s end=%v", got, elements[0].IntervalEnd)
	}
	if got := net.IP(elements[1].Key).String(); got != "2001:db8::4" || !elements[1].IntervalEnd {
		t.Fatalf("second=%s end=%v", got, elements[1].IntervalEnd)
	}
}

func TestIPv6CIDRsToSetElementsRejectsWholeInternet(t *testing.T) {
	if _, err := ipv6CIDRsToSetElements([]string{"::/0"}); err == nil {
		t.Fatal("::/0 was accepted")
	}
}

func TestParseRouteDestinationGatewaySupportsIPv6(t *testing.T) {
	destination, gateway, err := parseRouteDestinationGateway(
		"2001:db8:10::/64",
		"fe80::1",
	)
	if err != nil {
		t.Fatal(err)
	}
	if destination.String() != "2001:db8:10::/64" ||
		gateway.String() != "fe80::1" {
		t.Fatalf("destination=%s gateway=%s", destination, gateway)
	}
}

func TestParseRouteDestinationGatewayRejectsMixedFamilies(t *testing.T) {
	if _, _, err := parseRouteDestinationGateway(
		"192.0.2.0/24",
		"2001:db8::1",
	); err == nil {
		t.Fatal("mixed route families were accepted")
	}
}

func TestIPSRecoveryManagementIsLimitedToEnabledSeedRules(t *testing.T) {
	base := FirewallRule{
		ID: "def-ssh", Chain: "input", Family: "any", Protocol: "tcp",
		DstPort: "22", Action: "pass", Enabled: true,
	}
	if !isIPSRecoveryManagementRule(base) {
		t.Fatal("enabled SSH anti-lockout rule was not selected")
	}
	base.Enabled = false
	if isIPSRecoveryManagementRule(base) {
		t.Fatal("disabled SSH rule was selected")
	}
	base.Enabled = true
	base.ID = "custom-web"
	if isIPSRecoveryManagementRule(base) {
		t.Fatal("custom service rule was selected as a control-plane bypass")
	}
}

func TestReverseManagementRuleMirrorsServerPortsAndAddresses(t *testing.T) {
	response := reverseManagementRule(FirewallRule{
		ID: "def-web", Chain: "input", Family: "ipv4", Protocol: "tcp",
		SrcAddr: "192.0.2.0/24", DstAddr: "192.0.2.10",
		SrcPort: "40000-65535", DstPort: "8080", Action: "pass", Enabled: true,
	})
	if response.Chain != "output" || response.SrcPort != "8080" ||
		response.DstPort != "40000-65535" || response.SrcAddr != "192.0.2.10" ||
		response.DstAddr != "192.0.2.0/24" {
		t.Fatalf("unexpected reversed management rule: %#v", response)
	}
}

func TestCompileNATRulesRejectsEnabledPortForwardInHostMode(t *testing.T) {
	fm := &FirewallManager{mode: model.ModeHost, wanIface: "enp1s0"}
	_, err := fm.compileNATRules([]NATRule{{
		ID: "nat-host", Protocol: "tcp", Interface: "enp1s0",
		ExtPort: "8443", IntIP: "192.168.10.20", IntPort: "443", Enabled: true,
	}})
	if err == nil {
		t.Fatal("enabled Port Forward was accepted in Host mode")
	}
}

func TestValidateVPNPolicyRestrictsIngressAndRoutedHostMode(t *testing.T) {
	gateway := &FirewallManager{mode: model.ModeGateway, wanIface: "wan0", lanIface: "lan0"}
	policy := model.VPNFirewallPolicy{
		Enabled: true, InterfaceName: "secentral-wg0", IngressInterface: "wan0", ListenPort: 51820,
		Peers: []model.VPNFirewallPeerPolicy{{
			ID: "notebook", Mode: "remote_access", SourceNetworks: []string{"10.44.0.2/32"}, Destinations: []string{"10.77.20.0/24"},
		}},
	}
	if err := gateway.validateVPNPolicy(policy); err != nil {
		t.Fatalf("valid Gateway VPN policy rejected: %v", err)
	}
	wrongIngress := policy
	wrongIngress.IngressInterface = "lan0"
	if err := gateway.validateVPNPolicy(wrongIngress); err == nil {
		t.Fatal("VPN ingress on a non-WAN interface was accepted")
	}
	host := &FirewallManager{mode: model.ModeHost, wanIface: "eth0"}
	policy.IngressInterface = "eth0"
	if err := host.validateVPNPolicy(policy); err == nil || !strings.Contains(err.Error(), "Gateway") {
		t.Fatalf("Host mode accepted routed VPN policy: %v", err)
	}
}

func TestValidateInternalNetworkPolicyKeepsWANAndLoopbackOut(t *testing.T) {
	host := &FirewallManager{mode: model.ModeHost, wanIface: "eth0"}
	if _, err := host.validateInternalNetworkPolicy(model.InternalNetworkFirewallPolicy{Enabled: true, Interfaces: []string{"lan0"}}); err == nil {
		t.Fatal("Host mode accepted a routed internal-network policy")
	}
	gateway := &FirewallManager{mode: model.ModeGateway, wanIface: "wan0", lanIface: "lan0"}
	if _, err := gateway.validateInternalNetworkPolicy(model.InternalNetworkFirewallPolicy{Enabled: true, Interfaces: []string{"wan0"}}); err == nil {
		t.Fatal("WAN interface was accepted as an internal DHCP network")
	}
	if _, err := gateway.validateInternalNetworkPolicy(model.InternalNetworkFirewallPolicy{Enabled: true, Interfaces: []string{"lo"}}); err == nil {
		t.Fatal("loopback was accepted as an internal DHCP network")
	}
}

func TestWireGuardIngressPermissionIsUDPOnWANOnly(t *testing.T) {
	manager, err := NewFirewallManager("wan0", "lan0", model.ModeGateway)
	if err != nil {
		t.Fatal(err)
	}
	variants, err := manager.buildRuleVariants(FirewallRule{
		ID: "vpn-wireguard-ingress", Chain: "input", Family: "any", Protocol: "udp",
		DstPort: "51820", Action: "pass", Enabled: true, SystemMatch: "wan_interface",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(variants) != 2 {
		t.Fatalf("variants=%d want=2 (IPv4/IPv6 x UDP)", len(variants))
	}
	for position, variant := range variants {
		var wanFound, udpFound, portFound, acceptFound bool
		for _, item := range variant {
			switch value := item.(type) {
			case *expr.Cmp:
				wanFound = wanFound || string(value.Data) == string(ifaceBytes("wan0"))
				udpFound = udpFound || (len(value.Data) == 1 && value.Data[0] == 17)
				portFound = portFound || string(value.Data) == string(htons(51820))
			case *expr.Verdict:
				acceptFound = acceptFound || value.Kind == expr.VerdictAccept
			}
		}
		if !wanFound || !udpFound || !portFound || !acceptFound {
			t.Fatalf("variant %d is not a WAN-only UDP/51820 accept: %#v", position, variant)
		}
	}
}

func TestCompileNATRulesAllowsDisabledLegacyRuleInHostMode(t *testing.T) {
	fm := &FirewallManager{mode: model.ModeHost, wanIface: "enp1s0"}
	compiled, err := fm.compileNATRules([]NATRule{{
		ID: "legacy", Protocol: "tcp", Interface: "enp1s0",
		ExtPort: "8443", IntIP: "192.168.10.20", IntPort: "443", Enabled: false,
	}})
	if err != nil {
		t.Fatalf("disabled legacy Host NAT rule rejected: %v", err)
	}
	if len(compiled) != 0 {
		t.Fatalf("compiled=%d want=0", len(compiled))
	}
}

func TestCompileNATRulesRejectsNonWANIngress(t *testing.T) {
	fm := &FirewallManager{mode: model.ModeGateway, wanIface: "wan0", lanIface: "lan0"}
	_, err := fm.compileNATRules([]NATRule{{
		ID: "wrong-iface", Protocol: "tcp", Interface: "lan0", ExtPort: "8443",
		IntIP: "192.168.10.20", IntPort: "443", Enabled: true,
	}})
	if err == nil {
		t.Fatal("Port Forward bound to a non-WAN interface was accepted")
	}
}

func TestCompileNATRulesRejectsDuplicateExternalTuple(t *testing.T) {
	fm := &FirewallManager{mode: model.ModeGateway, wanIface: "wan0", lanIface: "lan0"}
	_, err := fm.compileNATRules([]NATRule{
		{ID: "one", Protocol: "tcp", Interface: "wan0", ExtPort: "8443", IntIP: "192.168.10.20", IntPort: "443", Enabled: true},
		{ID: "two", Protocol: "tcp", Interface: "wan0", ExtPort: "8443", IntIP: "192.168.10.30", IntPort: "443", Enabled: true},
	})
	if err == nil {
		t.Fatal("duplicate WAN/protocol/external-port tuple was accepted")
	}
}

func TestNATForwardExpressionsMatchPostDNATDestinationAndAccept(t *testing.T) {
	fm := &FirewallManager{mode: model.ModeGateway, wanIface: "wan0", lanIface: "lan0"}
	compiled, err := fm.compileNATRules([]NATRule{{
		ID: "one", Protocol: "tcp", Interface: "wan0", ExtPort: "8443",
		IntIP: "192.168.10.20", IntPort: "443", Enabled: true,
	}})
	if err != nil {
		t.Fatal(err)
	}
	expressions := fm.natForwardExpressions(compiled[0])
	var networkDestination, transportDestination, accept bool
	for _, expression := range expressions {
		switch item := expression.(type) {
		case *expr.Payload:
			if item.Base == expr.PayloadBaseNetworkHeader && item.Offset == 16 && item.Len == 4 {
				networkDestination = true
			}
			if item.Base == expr.PayloadBaseTransportHeader && item.Offset == 2 && item.Len == 2 {
				transportDestination = true
			}
		case *expr.Verdict:
			if item.Kind == expr.VerdictAccept {
				accept = true
			}
		}
	}
	if !networkDestination || !transportDestination || !accept {
		t.Fatalf("post-DNAT forward match incomplete: network=%v transport=%v accept=%v", networkDestination, transportDestination, accept)
	}
}

func TestIPSRecoveryManagementRecognizesSeededManagementRules(t *testing.T) {
	for _, id := range []string{"def-ssh", "def-web"} {
		if !isIPSRecoveryManagementRule(FirewallRule{ID: id, Chain: "input", Protocol: "tcp", Action: "pass", Enabled: true}) {
			t.Fatalf("%s was not recognized as an IPS recovery management rule", id)
		}
	}
	if isIPSRecoveryManagementRule(FirewallRule{ID: "custom", Chain: "input", Protocol: "tcp", Action: "pass", Enabled: true}) {
		t.Fatal("custom rule was incorrectly treated as an IPS recovery management rule")
	}
}

func TestManagementWebRuleKeepsInterfaceProtocolAndPortMatch(t *testing.T) {
	manager, err := NewFirewallManager("wan0", "lan0", model.ModeGateway)
	if err != nil {
		t.Fatal(err)
	}
	variants, err := manager.buildRuleVariants(FirewallRule{
		ID: "def-web", Chain: "input", Family: "ipv4", Protocol: "tcp",
		SrcAddr: "any", DstAddr: "any", DstPort: "1699", Action: "pass",
		Enabled: true, SystemMatch: "management_interface",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(variants) != 1 {
		t.Fatalf("variants=%d want=1", len(variants))
	}
	var hasInterface, hasPort bool
	for _, expression := range variants[0] {
		switch item := expression.(type) {
		case *expr.Meta:
			if item.Key == expr.MetaKeyIIFNAME {
				hasInterface = true
			}
		case *expr.Payload:
			if item.Base == expr.PayloadBaseTransportHeader && item.Offset == 2 && item.Len == 2 {
				hasPort = true
			}
		}
	}
	if !hasInterface || !hasPort {
		t.Fatalf("management rule lost interface or TCP destination-port constraint: %#v", variants[0])
	}
}

func TestManagementWANLANRuleExpandsAcrossBothGatewayInterfaces(t *testing.T) {
	manager, err := NewFirewallManager("wan0", "lan0", model.ModeGateway)
	if err != nil {
		t.Fatal(err)
	}
	variants, err := manager.buildRuleVariants(FirewallRule{
		ID: "def-web", Chain: "input", Family: "ipv4", Protocol: "tcp",
		SrcAddr: "any", DstAddr: "any", DstPort: "1699", Action: "pass",
		Enabled: true, SystemMatch: "management_wan_lan",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(variants) != 2 {
		t.Fatalf("variants=%d want=2", len(variants))
	}
	matched := map[string]bool{}
	for _, variant := range variants {
		for _, expression := range variant {
			cmp, ok := expression.(*expr.Cmp)
			if !ok || cmp.Register != 1 {
				continue
			}
			if string(cmp.Data) == string(ifaceBytes("wan0")) {
				matched["wan0"] = true
			}
			if string(cmp.Data) == string(ifaceBytes("lan0")) {
				matched["lan0"] = true
			}
		}
	}
	if !matched["wan0"] || !matched["lan0"] {
		t.Fatalf("WAN/LAN management variants did not constrain both interfaces: %#v", matched)
	}

	reverse := reverseManagementRule(FirewallRule{ID: "def-web", Chain: "input", Family: "ipv4", Protocol: "tcp", Action: "pass", Enabled: true, SystemMatch: "management_wan_lan"})
	if reverse.SystemMatch != "management_wan_lan_egress" || reverse.Chain != "output" {
		t.Fatalf("unexpected reverse management rule: %#v", reverse)
	}
}

func TestGatewayInterfaceSystemMatchesKeepProtocolPortsAndCounter(t *testing.T) {
	manager, err := NewFirewallManager("wan0", "lan0", model.ModeGateway)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, systemMatch, iface, srcPort, dstPort string
	}{
		{name: "WAN DHCP client", systemMatch: "wan_interface", iface: "wan0", srcPort: "67", dstPort: "68"},
		{name: "LAN DHCP server", systemMatch: "lan_interface", iface: "lan0", srcPort: "68", dstPort: "67"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			variants, err := manager.buildRuleVariants(FirewallRule{Chain: "input", Family: "ipv4", Protocol: "udp",
				SrcAddr: "any", DstAddr: "any", SrcPort: tc.srcPort, DstPort: tc.dstPort,
				Action: "pass", Enabled: true, SystemMatch: tc.systemMatch})
			if err != nil {
				t.Fatal(err)
			}
			if len(variants) != 1 {
				t.Fatalf("variants=%d want=1", len(variants))
			}
			var ifaceFound, transportFound, counterFound bool
			for _, item := range variants[0] {
				switch x := item.(type) {
				case *expr.Cmp:
					if string(x.Data) == string(ifaceBytes(tc.iface)) {
						ifaceFound = true
					}
				case *expr.Payload:
					if x.Base == expr.PayloadBaseTransportHeader {
						transportFound = true
					}
				case *expr.Counter:
					counterFound = true
				}
			}
			if !ifaceFound || !transportFound || !counterFound {
				t.Fatalf("interface/transport/counter constraints missing: %#v", variants[0])
			}
		})
	}
}

func TestHostIPv6StructuralMatchesStayInterfaceScopedAndExcludeEcho(t *testing.T) {
	manager, err := NewFirewallManager("eth0", "", model.ModeHost)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		systemMatch string
		firstType   byte
		lastType    byte
	}{
		{name: "errors", systemMatch: "host_ipv6_errors", firstType: 1, lastType: 4},
		{name: "ndp", systemMatch: "host_ipv6_ndp", firstType: 134, lastType: 136},
	} {
		t.Run(tc.name, func(t *testing.T) {
			variants, err := manager.buildRuleVariants(FirewallRule{Chain: "input", Family: "ipv6", Protocol: "icmp", Action: "pass", Enabled: true, SystemMatch: tc.systemMatch})
			if err != nil {
				t.Fatal(err)
			}
			if len(variants) != 1 {
				t.Fatalf("variants=%d want=1", len(variants))
			}
			var ifaceFound, ipv6Found, icmpv6Found, typeRangeFound, acceptFound bool
			for _, item := range variants[0] {
				switch value := item.(type) {
				case *expr.Cmp:
					ifaceFound = ifaceFound || string(value.Data) == string(ifaceBytes("eth0"))
					ipv6Found = ipv6Found || (len(value.Data) == 1 && value.Data[0] == byte(unix.NFPROTO_IPV6))
					icmpv6Found = icmpv6Found || (len(value.Data) == 1 && value.Data[0] == 58)
				case *expr.Range:
					typeRangeFound = len(value.FromData) == 1 && len(value.ToData) == 1 && value.FromData[0] == tc.firstType && value.ToData[0] == tc.lastType
				case *expr.Verdict:
					acceptFound = value.Kind == expr.VerdictAccept
				}
			}
			if !ifaceFound || !ipv6Found || !icmpv6Found || !typeRangeFound || !acceptFound {
				t.Fatalf("Host IPv6 structural rule is incomplete: %#v", variants[0])
			}
		})
	}
}

func TestConntrackInvalidSystemMatchDropsWithCounter(t *testing.T) {
	variants, err := buildRuleVariants(FirewallRule{Chain: "input", Action: "drop", SystemMatch: "conntrack_invalid"})
	if err != nil {
		t.Fatal(err)
	}
	var ctFound, counterFound, dropFound bool
	for _, item := range variants[0] {
		switch x := item.(type) {
		case *expr.Ct:
			ctFound = true
		case *expr.Counter:
			counterFound = true
		case *expr.Verdict:
			dropFound = x.Kind == expr.VerdictDrop
		}
	}
	if !ctFound || !counterFound || !dropFound {
		t.Fatalf("invalid-state rule is incomplete: %#v", variants[0])
	}
}

func TestDNSAntiBypassForwardPolicyCoversBothFamiliesAndTransports(t *testing.T) {
	manager, err := NewFirewallManager("wan0", "lan0", model.ModeGateway)
	if err != nil {
		t.Fatal(err)
	}
	variants, err := manager.buildRuleVariants(FirewallRule{
		ID: "dns-external-encrypted", Chain: "forward", Family: "any", Protocol: "tcp/udp",
		SrcAddr: "any", DstAddr: "any", DstPort: "853", Action: "drop", Enabled: true,
		SystemMatch: "lan_ingress",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(variants) != 4 {
		t.Fatalf("variants=%d want=4 (IPv4/IPv6 x TCP/UDP)", len(variants))
	}
	for position, variant := range variants {
		var lanFound, dropFound bool
		for _, item := range variant {
			switch value := item.(type) {
			case *expr.Cmp:
				lanFound = lanFound || string(value.Data) == string(ifaceBytes("lan0"))
			case *expr.Verdict:
				dropFound = dropFound || value.Kind == expr.VerdictDrop
			}
		}
		if !lanFound || !dropFound {
			t.Fatalf("variant %d does not constrain LAN and drop: %#v", position, variant)
		}
	}
}

func TestDoTLANPermissionIsTCP853OnProtectedInterfaceOnly(t *testing.T) {
	manager, err := NewFirewallManager("wan0", "lan0", model.ModeGateway)
	if err != nil {
		t.Fatal(err)
	}
	variants, err := manager.buildRuleVariants(FirewallRule{
		ID: "dns-dot-lan", Chain: "input", Family: "any", Protocol: "tcp",
		SrcAddr: "any", DstAddr: "any", DstPort: "853", Action: "pass", Enabled: true,
		SystemMatch: "lan_interface",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(variants) != 2 {
		t.Fatalf("variants=%d want=2 (IPv4/IPv6 x TCP)", len(variants))
	}
	for position, variant := range variants {
		var lanFound, tcpFound, portFound, acceptFound bool
		for _, item := range variant {
			switch value := item.(type) {
			case *expr.Cmp:
				lanFound = lanFound || string(value.Data) == string(ifaceBytes("lan0"))
				tcpFound = tcpFound || (len(value.Data) == 1 && value.Data[0] == 6)
				portFound = portFound || string(value.Data) == string(htons(853))
			case *expr.Verdict:
				acceptFound = acceptFound || value.Kind == expr.VerdictAccept
			}
		}
		if !lanFound || !tcpFound || !portFound || !acceptFound {
			t.Fatalf("variant %d is not a LAN-only TCP/853 accept: %#v", position, variant)
		}
	}
}

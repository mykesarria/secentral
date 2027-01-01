package validate

import "testing"

func TestFirewallRulePriorityRange(t *testing.T) {
	valid := -1000
	input := FirewallRuleInput{
		Priority: &valid, Name: "Bloquear IP", Chain: "output", Protocol: "any",
		SrcAddr: "any", DstAddr: "203.0.113.20", Action: "drop",
	}
	if err := FirewallRule(input); err != nil {
		t.Fatalf("valid priority rejected: %v", err)
	}
	invalid := -10001
	input.Priority = &invalid
	if err := FirewallRule(input); err == nil {
		t.Fatal("out-of-range priority should be rejected")
	}
}

func TestFirewallRuleAcceptsNamesUsedBySeededAndLocalizedRules(t *testing.T) {
	priority := 10
	for _, name := range []string{
		"Ping e Diagnóstico",
		"Anti-Lockout: SSH",
		"DNS (TCP/UDP) - VLAN 10",
	} {
		input := FirewallRuleInput{
			Priority: &priority, Name: name, Chain: "input", Family: "any",
			Protocol: "any", SrcAddr: "any", DstAddr: "any", Action: "pass",
		}
		if err := FirewallRule(input); err != nil {
			t.Fatalf("valid localized rule name %q rejected: %v", name, err)
		}
	}
}

func TestFirewallRuleStillRejectsMarkupInName(t *testing.T) {
	input := FirewallRuleInput{
		Name: "Regra <script>", Chain: "input", Family: "any", Protocol: "any",
		SrcAddr: "any", DstAddr: "any", Action: "pass",
	}
	if err := FirewallRule(input); err == nil {
		t.Fatal("rule name containing markup was accepted")
	}
}

func TestFirewallRuleAcceptsIPv6AndDualStack(t *testing.T) {
	input := FirewallRuleInput{
		Name: "Bloquear rede IPv6", Chain: "output", Family: "ipv6",
		Protocol: "any", SrcAddr: "any", DstAddr: "2001:db8::/32",
		Action: "drop",
	}
	if err := FirewallRule(input); err != nil {
		t.Fatalf("valid IPv6 rule rejected: %v", err)
	}

	input.Family = "any"
	if err := FirewallRule(input); err != nil {
		t.Fatalf("family any should infer IPv6: %v", err)
	}
}

func TestFirewallRuleRejectsFamilyMismatch(t *testing.T) {
	input := FirewallRuleInput{
		Name: "Família divergente", Chain: "input", Family: "ipv4",
		Protocol: "tcp", SrcAddr: "2001:db8::1", DstAddr: "any",
		DstPort: "443", Action: "drop",
	}
	if err := FirewallRule(input); err == nil {
		t.Fatal("IPv6 address with IPv4 family was accepted")
	}

	input.Family = "any"
	input.DstAddr = "192.0.2.10"
	if err := FirewallRule(input); err == nil {
		t.Fatal("mixed source/destination families were accepted")
	}
}

func TestNormalizeFirewallFamilyInfersExplicitAddress(t *testing.T) {
	if got := NormalizeFirewallFamily("any", "any", "2001:db8::/32"); got != "ipv6" {
		t.Fatalf("family=%q want=ipv6", got)
	}
	if got := NormalizeFirewallFamily("", "192.0.2.10", "any"); got != "ipv4" {
		t.Fatalf("family=%q want=ipv4", got)
	}
	if got := NormalizeFirewallFamily("any", "any", "any"); got != "any" {
		t.Fatalf("family=%q want=any", got)
	}
}

func TestNATRuleRequiresSinglePorts(t *testing.T) {
	base := NATRuleInput{
		Name: "Web interno", Protocol: "tcp", Interface: "wan0",
		ExtPort: "8443", IntIP: "192.168.10.20", IntPort: "443",
	}
	if err := NATRule(base); err != nil {
		t.Fatalf("valid single-port NAT rejected: %v", err)
	}
	for _, invalid := range []string{"80,443", "8000-8010", "0", "65536", "443abc"} {
		input := base
		input.ExtPort = invalid
		if err := NATRule(input); err == nil {
			t.Fatalf("invalid NAT external port %q was accepted", invalid)
		}
	}
}

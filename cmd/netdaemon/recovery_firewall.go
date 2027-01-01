package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/secentral/secentral/internal/model"
)

const recoveryLANDHCPStateFile = "recovery-lan-dhcp"

func recoveryLANDHCPStatePath(stateDir string) string {
	return filepath.Join(stateDir, recoveryLANDHCPStateFile)
}

func loadRecoveryLANDHCPState(stateDir string) (bool, bool, error) {
	path := recoveryLANDHCPStatePath(stateDir)
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return false, false, nil
	}
	if err != nil {
		return false, false, fmt.Errorf("read recovery LAN DHCP state: %w", err)
	}
	switch strings.ToLower(strings.TrimSpace(string(data))) {
	case "true":
		return true, true, nil
	case "false":
		return false, true, nil
	default:
		return false, true, fmt.Errorf("invalid recovery LAN DHCP state in %s", path)
	}
}

func persistRecoveryLANDHCPState(stateDir string, enabled bool) error {
	info, err := os.Lstat(stateDir)
	if err != nil {
		return fmt.Errorf("inspect recovery LAN DHCP state directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("recovery LAN DHCP state path %q must be a real directory", stateDir)
	}
	tmp, err := os.CreateTemp(stateDir, ".recovery-lan-dhcp-*.tmp")
	if err != nil {
		return fmt.Errorf("create recovery LAN DHCP state: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	defer cleanup()

	value := "false\n"
	if enabled {
		value = "true\n"
	}
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod recovery LAN DHCP state: %w", err)
	}
	if _, err := tmp.WriteString(value); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write recovery LAN DHCP state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync recovery LAN DHCP state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close recovery LAN DHCP state: %w", err)
	}
	if err := os.Rename(tmpName, recoveryLANDHCPStatePath(stateDir)); err != nil {
		return fmt.Errorf("replace recovery LAN DHCP state: %w", err)
	}
	return nil
}

// renderRecoveryFirewall builds the deliberately small fail-closed policy that
// nftables loads before the Manager can reconcile the desired state from
// SQLite. The recovery file is not a second source of truth for the firewall:
// it only preserves the administrative channels needed to recover the box.
func renderRecoveryFirewall(cfg Config, rules []model.FirewallRule) ([]byte, error) {
	sshPorts, sshEnabled, sshScoped, sshIfaces, err := recoverySSHPolicy(cfg, rules)
	if err != nil {
		return nil, err
	}
	if cfg.ManagerPort < 1 || cfg.ManagerPort > 65535 {
		return nil, fmt.Errorf("invalid recovery Manager port %d", cfg.ManagerPort)
	}

	managementIfaces := recoveryManagementInterfaces(cfg, rules)
	icmpEnabled := recoveryRuleEnabled(rules, "def-icmp")
	dhcp4Enabled := recoveryRuleEnabled(rules, "def-dhcp")
	dhcp6Enabled := recoveryRuleEnabled(rules, "def-dhcp6")

	var b strings.Builder
	b.WriteString("#!/usr/sbin/nft -f\n")
	b.WriteString("# SECENTRAL recovery bootstrap — synchronized by secentral-netdaemon.\n")
	b.WriteString("# Input/forward remain default-DROP; only recovery administration and\n")
	b.WriteString("# required DHCP control traffic stay reachable before Manager reconciliation.\n\n")
	b.WriteString("flush ruleset\n\n")
	b.WriteString("table inet secentral {\n")
	b.WriteString("  chain input {\n")
	b.WriteString("    type filter hook input priority 0; policy drop;\n\n")
	b.WriteString("    iif lo counter accept\n")
	b.WriteString("    ct state invalid counter drop\n")
	b.WriteString("    ct state established,related counter accept\n\n")
	if icmpEnabled {
		b.WriteString("    ip protocol icmp counter accept  # explicit ICMP policy\n")
		b.WriteString("    ip6 nexthdr icmpv6 counter accept  # explicit ICMPv6 policy\n")
	}
	if sshEnabled {
		for _, port := range sshPorts {
			if sshScoped {
				for _, iface := range sshIfaces {
					fmt.Fprintf(&b, "    iifname %s tcp dport %d counter accept  # recovery SSH continuity\n", strconv.Quote(iface), port)
				}
			} else {
				fmt.Fprintf(&b, "    tcp dport %d counter accept  # recovery SSH continuity\n", port)
			}
		}
	}
	for _, iface := range managementIfaces {
		fmt.Fprintf(&b, "    iifname %s tcp dport %d counter accept  # recovery Manager continuity\n", strconv.Quote(iface), cfg.ManagerPort)
	}
	if cfg.Mode.IsGateway() {
		fmt.Fprintf(&b, "    iifname %s udp sport 67 udp dport 68 counter accept  # WAN DHCPv4 client\n", strconv.Quote(cfg.WANIface))
		if cfg.RecoveryLANDHCPEnabled {
			fmt.Fprintf(&b, "    iifname %s udp sport 68 udp dport 67 counter accept  # LAN DHCPv4 server\n", strconv.Quote(cfg.LANIface))
		}
	} else {
		// ICMPv6 echo stays closed. These protocol-control messages are required
		// for a Host to retain working IPv6 neighbor discovery, routing and PMTU.
		fmt.Fprintf(&b, "    iifname %s icmpv6 type { 1, 2, 3, 4, 134, 135, 136 } counter accept  # essential Host IPv6 control\n", strconv.Quote(cfg.Iface))
		if dhcp4Enabled {
			fmt.Fprintf(&b, "    iifname %s udp sport 67 udp dport 68 counter accept  # Host DHCPv4 client\n", strconv.Quote(cfg.Iface))
		}
		if dhcp6Enabled {
			fmt.Fprintf(&b, "    iifname %s udp sport 547 udp dport 546 counter accept  # Host DHCPv6 client\n", strconv.Quote(cfg.Iface))
		}
	}
	b.WriteString("  }\n\n")
	b.WriteString("  chain output {\n")
	b.WriteString("    type filter hook output priority 0; policy accept;\n")
	b.WriteString("  }\n\n")
	b.WriteString("  chain forward {\n")
	b.WriteString("    type filter hook forward priority 0; policy drop;\n")
	b.WriteString("  }\n\n")
	b.WriteString("  chain ips_input {\n")
	b.WriteString("    type filter hook input priority 10; policy accept;\n")
	b.WriteString("  }\n\n")
	b.WriteString("  chain ips_output {\n")
	b.WriteString("    type filter hook output priority 10; policy accept;\n")
	b.WriteString("  }\n\n")
	b.WriteString("  chain ips_forward {\n")
	b.WriteString("    type filter hook forward priority 10; policy accept;\n")
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return []byte(b.String()), nil
}

func recoveryRuleEnabled(rules []model.FirewallRule, id string) bool {
	for i := range rules {
		rule := rules[i]
		if rule.ID == id {
			return rule.Enabled && rule.Action == model.ActionPass && rule.Chain == model.ChainInput
		}
	}
	return false
}

func recoverySSHPolicy(cfg Config, rules []model.FirewallRule) (ports []int, enabled bool, scoped bool, ifaces []string, err error) {
	var ssh *model.FirewallRule
	for i := range rules {
		if rules[i].ID == "def-ssh" {
			ssh = &rules[i]
			break
		}
	}
	// Deletion/disablement is an explicit operator decision. Recovery must never
	// recreate an SSH opening that is absent from the confirmed SECENTRAL state.
	if ssh == nil || !ssh.Enabled || ssh.Action != model.ActionPass || ssh.Chain != model.ChainInput {
		return nil, false, false, nil, nil
	}
	// Gateway recovery preserves the historical administration contract: older
	// persisted def-ssh rows may not have a protocol value even though the rule
	// semantically represented TCP SSH. Host mode is deliberately stricter and
	// never turns an ambiguous legacy row into a remotely reachable service.
	if ssh.Protocol == "" {
		if !cfg.Mode.IsGateway() {
			return nil, false, false, nil, nil
		}
	} else if ssh.Protocol != "tcp" && ssh.Protocol != "tcp/udp" {
		return nil, false, false, nil, nil
	}
	portSpec := strings.TrimSpace(ssh.DstPort)
	if portSpec == "" {
		portSpec = cfg.RecoverySSHPorts
	}
	ports, err = normalizedRecoveryPorts(portSpec)
	if err != nil {
		return nil, false, false, nil, fmt.Errorf("recovery SSH ports from confirmed rule: %w", err)
	}

	if !cfg.Mode.IsGateway() {
		switch ssh.SystemMatch {
		case "":
			return ports, true, false, nil, nil
		case "management_interface":
			return ports, true, true, uniqueNonEmptyInterfaces(cfg.Iface), nil
		default:
			return nil, false, false, nil, nil
		}
	}
	switch ssh.SystemMatch {
	case "":
		// Preserve legacy Gateway policies that were explicitly stored without an
		// interface scope; do not synthesize this state when the rule is missing.
		return ports, true, false, nil, nil
	case "management_interface":
		return ports, true, true, uniqueNonEmptyInterfaces(cfg.LANIface), nil
	case "management_wan_lan":
		return ports, true, true, uniqueNonEmptyInterfaces(cfg.WANIface, cfg.LANIface), nil
	default:
		return nil, false, false, nil, nil
	}
}

func uniqueNonEmptyInterfaces(ifaces ...string) []string {
	seen := make(map[string]struct{}, len(ifaces))
	out := make([]string, 0, len(ifaces))
	for _, iface := range ifaces {
		iface = strings.TrimSpace(iface)
		if iface == "" {
			continue
		}
		if _, exists := seen[iface]; exists {
			continue
		}
		seen[iface] = struct{}{}
		out = append(out, iface)
	}
	return out
}

func recoveryManagementInterfaces(cfg Config, rules []model.FirewallRule) []string {
	var web *model.FirewallRule
	for i := range rules {
		if rules[i].ID == "def-web" {
			web = &rules[i]
			break
		}
	}
	if web == nil || !web.Enabled || web.Action != model.ActionPass || web.Chain != model.ChainInput {
		return nil
	}

	var ifaces []string
	if cfg.Mode.IsGateway() {
		switch web.SystemMatch {
		case "management_wan_lan":
			ifaces = append(ifaces, cfg.WANIface, cfg.LANIface)
		case "management_interface", "":
			ifaces = append(ifaces, cfg.LANIface)
		default:
			return nil
		}
	} else {
		ifaces = append(ifaces, cfg.Iface)
	}

	return uniqueNonEmptyInterfaces(ifaces...)
}

func normalizedRecoveryPorts(raw string) ([]int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []int{22}, nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n'
	})
	seen := make(map[int]struct{}, len(parts))
	ports := make([]int, 0, len(parts))
	for _, part := range parts {
		port, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid port %q", part)
		}
		if _, ok := seen[port]; ok {
			continue
		}
		seen[port] = struct{}{}
		ports = append(ports, port)
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("no valid ports")
	}
	sort.Ints(ports)
	return ports, nil
}

func nftBinary() string {
	if value := strings.TrimSpace(os.Getenv("SECENTRAL_NFT_BINARY")); value != "" {
		return value
	}
	return "nft"
}

func validateNftablesFile(path string) error {
	output, err := exec.Command(nftBinary(), "--check", "--file", path).CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft --check %s: %w: %s", path, err, strings.TrimSpace(string(output)))
	}
	return nil
}

func applyRecoveryFirewallFile(path string) error {
	if err := validateNftablesFile(path); err != nil {
		return err
	}
	output, err := exec.Command(nftBinary(), "--file", path).CombinedOutput()
	if err != nil {
		return fmt.Errorf("apply recovery nftables %s: %w: %s", path, err, strings.TrimSpace(string(output)))
	}
	return nil
}

func persistRecoveryFirewall(path string, cfg Config, rules []model.FirewallRule) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("recovery nftables path is empty")
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("recovery nftables path must be absolute")
	}
	data, err := renderRecoveryFirewall(cfg, rules)
	if err != nil {
		return err
	}

	dir := filepath.Dir(path)
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("inspect recovery nftables directory: %w", err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return fmt.Errorf("recovery nftables directory %q must be a real directory", dir)
	}
	tmp, err := os.CreateTemp(dir, ".secentral-nftables-*.tmp")
	if err != nil {
		return fmt.Errorf("create recovery nftables temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	defer cleanup()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write recovery nftables temp file: %w", err)
	}
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod recovery nftables temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync recovery nftables temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close recovery nftables temp file: %w", err)
	}
	if err := validateNftablesFile(tmpName); err != nil {
		return fmt.Errorf("validate recovery nftables policy: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace recovery nftables policy: %w", err)
	}

	// Best-effort directory fsync makes the rename durable across sudden power
	// loss without turning filesystems that reject directory fsync into a policy
	// application failure.
	if dirHandle, err := os.Open(dir); err == nil {
		_ = dirHandle.Sync()
		_ = dirHandle.Close()
	}
	return nil
}

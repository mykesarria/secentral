#!/usr/bin/env python3
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def require(haystack: str, needle: str, label: str, errors: list[str]) -> None:
    if needle not in haystack:
        errors.append(f"missing {label}: {needle}")


def forbid(haystack: str, needle: str, label: str, errors: list[str]) -> None:
    if needle in haystack:
        errors.append(f"forbidden {label}: {needle}")


def main() -> None:
    errors: list[str] = []
    fw = text("internal/store/firewall.go")
    fw_tests = text("internal/store/sqlite_firewall_test.go")
    recovery = text("cmd/netdaemon/recovery_firewall.go")
    recovery_tests = text("cmd/netdaemon/main_test.go")
    installer = text("installer/install.sh")

    # Fresh Host: remote/admin/service exposure is opt-in. Network-client
    # control traffic stays narrowly scoped to the selected protected interface.
    for marker in (
        'ID: "def-icmp"', 'Enabled: false',
        'ID: "def-ssh"', 'ID: "def-web"', 'ID: "def-dns"',
        'ID: "def-ipv6-errors"', 'SystemMatch: "host_ipv6_errors"',
        'ID: "def-ipv6-ndp"', 'SystemMatch: "host_ipv6_ndp"',
        'ID: "def-dhcp6"', 'SrcPort: "547"', 'DstPort: "546"',
        'SystemMatch: "management_interface"',
    ):
        require(fw, marker, "Host isolated seed", errors)
    require(fw_tests, "TestSeedDefaultFirewallRulesHostStartsIsolatedAndPreservesState", "Host seed regression test", errors)
    require(fw_tests, 'web.DstPort = "8443"', "existing SECENTRAL policy preservation assertion", errors)

    # Recovery follows confirmed SECENTRAL state; it must not synthesize SSH,
    # WebUI or ICMP openings when the corresponding rule is absent/disabled.
    require(recovery, 'if ssh == nil || !ssh.Enabled', "SSH recovery opt-in", errors)
    require(recovery, 'portSpec := strings.TrimSpace(ssh.DstPort)', "confirmed SSH port recovery", errors)
    require(recovery, 'icmpEnabled := recoveryRuleEnabled(rules, "def-icmp")', "ICMP recovery opt-in", errors)
    require(recovery, 'dhcp4Enabled := recoveryRuleEnabled(rules, "def-dhcp")', "DHCPv4 recovery state", errors)
    require(recovery, 'dhcp6Enabled := recoveryRuleEnabled(rules, "def-dhcp6")', "DHCPv6 recovery state", errors)
    require(recovery, 'icmpv6 type { 1, 2, 3, 4, 134, 135, 136 }', "essential Host IPv6 recovery", errors)
    require(recovery_tests, "TestRecoveryFirewallHostFollowsConfirmedIsolationState", "Host recovery regression test", errors)
    require(recovery_tests, "TestRecoveryFirewallHostRejectsAmbiguousLegacySSH", "Host ambiguous legacy SSH rejection", errors)
    require(recovery, 'if ssh.Protocol == "" {', "mode-aware legacy SSH compatibility", errors)
    require(recovery, 'if !cfg.Mode.IsGateway()', "Host strict legacy SSH handling", errors)
    require(recovery_tests, "TestRecoveryFirewallFollowsGatewayManagementAccess", "Gateway scoped administration recovery", errors)
    require(recovery_tests, "TestRecoveryFirewallPreservesLegacyUnscopedGatewaySSH", "Gateway legacy SSH continuity", errors)
    require(recovery, 'type filter hook output priority 0; policy accept;', "Host/Gateway recovery output-allow policy", errors)
    forbid(recovery, "Host keeps the historical interface-agnostic SSH recovery rule", "legacy Host auto-open recovery", errors)

    # SECENTRAL is the exclusive firewall owner. Third-party firewall managers
    # are disabled/masked and the validated bootstrap replaces the whole ruleset.
    for marker in (
        "for _fw_service in ufw firewalld netfilter-persistent iptables ip6tables; do",
        'systemctl stop "${_fw_service}.service"',
        'systemctl disable "${_fw_service}.service"',
        'systemctl mask "${_fw_service}.service"',
        'Competing firewall service ${_fw_service}.service is not masked after takeover',
        "SECENTRAL will take exclusive ownership",
        "flush ruleset",
        '_PRESERVE_SECENTRAL_HOST_RUNTIME=true',
        'Existing SECENTRAL Host ruleset kept active until desired-state reconciliation',
    ):
        require(installer, marker, "exclusive nftables takeover", errors)
    require(installer, 'if [[ "$MODE" == "gateway" ]]; then\n  for iface in "${MANAGEMENT_IFACES[@]}"; do', "Gateway-only bootstrap administration", errors)
    require(installer, 'Temporary Host firewall applied (input DROP; no SSH/WebUI/diagnostic-ICMP exposure)', "Host install isolation message", errors)
    require(installer, 'IPV6_CONTROL_RULES="    iifname', "Host bootstrap essential IPv6 control", errors)
    require(installer, 'SSH_PORT="$(secentral_detect_ssh_ports)"', "pipefail-safe SSH detection", errors)
    forbid(installer, "SSH_PORT=$(ss -tlnp | grep sshd", "legacy pipefail-prone SSH detection", errors)
    forbid(installer, "its SSH anti-lockout rule remains interface-agnostic", "legacy Host SSH bootstrap", errors)

    if errors:
        for error in errors:
            print(f"FAIL: {error}")
        raise SystemExit(1)
    print("PASS: Host isolation, SECENTRAL rule preservation and exclusive nftables ownership invariants hold")


if __name__ == "__main__":
    main()

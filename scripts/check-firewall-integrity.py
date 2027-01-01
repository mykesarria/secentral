#!/usr/bin/env python3
from __future__ import annotations

from pathlib import Path
import sys

from embedded_assets import unique_embedded_asset

ROOT = Path(__file__).resolve().parents[1]


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def require(text: str, needle: str, label: str, errors: list[str]) -> None:
    if needle not in text:
        errors.append(f"{label}: missing {needle!r}")


def forbid(text: str, needle: str, label: str, errors: list[str]) -> None:
    if needle in text:
        errors.append(f"{label}: forbidden {needle!r}")


def main() -> None:
    errors: list[str] = []

    fw = read("internal/netlink/firewall.go")
    daemon = read("cmd/netdaemon/dispatcher.go")
    protocol = read("cmd/netdaemon/protocol.go")
    api = read("internal/api/handlers.go")
    model = read("internal/model/firewall_runtime.go")
    validation = read("internal/validate/schema.go")
    fw_ui = read("webui/src/features/firewall/useFirewall.ts")
    fw_utils = read("webui/src/features/firewall/firewall.utils.ts")
    fw_view = read("webui/src/features/firewall/FirewallView.vue")
    nat_ui = read("webui/src/features/nat/useNat.ts")
    nat_view = read("webui/src/features/nat/NatView.vue")
    ids_css = read("webui/src/features/ids-ips/ids-ips.css")
    try:
        built_ids_css = unique_embedded_asset(ROOT, "IdsIpsView-*.css").read_text(encoding="utf-8")
        built_nat = unique_embedded_asset(ROOT, "NatView-*.js").read_text(encoding="utf-8")
    except AssertionError as error:
        errors.append(str(error))
        built_ids_css = ""
        built_nat = ""
    try:
        built_fw = unique_embedded_asset(ROOT, "FirewallView-*.js").read_text(encoding="utf-8")
        built_fw += unique_embedded_asset(ROOT, "firewall.api-*.js").read_text(encoding="utf-8")
    except AssertionError as error:
        errors.append(str(error))
        built_fw = ""

    # Desired state and applied state must be content-addressed, not inferred
    # from coincidentally equal counts.
    require(model, "func StateSignature", "runtime signature", errors)
    require(protocol, "lastFirewallSignature", "daemon firewall signature", errors)
    require(protocol, "lastNATSignature", "daemon NAT signature", errors)
    require(daemon, "last-known-good policy", "firewall rollback", errors)
    require(daemon, "policySignature", "firewall commit signature", errors)
    require(daemon, "natSignature", "NAT commit signature", errors)
    require(api, '"synchronized"] = runtimeStatus.AppliedSignature != "" && runtimeStatus.AppliedSignature == desiredSignature', "firewall synchronization", errors)
    require(api, '"synchronized"] = runtimeStatus.NATAppliedSignature != "" && runtimeStatus.NATAppliedSignature == desiredSignature', "NAT synchronization", errors)

    # HTTP mutations are transactions from the operator's perspective: a
    # rejected kernel state cannot remain silently persisted in SQLite.
    require(api, "rollbackFirewallStore", "firewall database rollback", errors)
    require(api, "rollbackNATStore", "NAT database rollback", errors)
    require(api, "writeMu sync.Mutex", "serialized policy writes", errors)
    require(api, "no confirmed firewall baseline is available", "commit-confirm baseline recovery trigger", errors)
    require(api, "restore confirmed firewall baseline", "commit-confirm baseline recovery apply", errors)
    require(api, 'rule.SystemMatch == "loopback"', "loopback rule immutability", errors)
    require(api, 'rule.SystemMatch == "established_related"', "state rule immutability", errors)
    forbid(api, 'rule.ID == "def-ssh"', "SSH rule immutability", errors)
    forbid(api, 'rule.ID == "def-web"', "web rule immutability", errors)
    require(fw_utils, "rule.system_match === 'loopback'", "frontend loopback immutability", errors)
    require(fw_utils, "rule.system_match === 'established_related'", "frontend state immutability", errors)
    forbid(fw_utils, "Boolean(rule.system_match)", "frontend blanket system_match lock", errors)

    # Emergency recovery must preserve the application table while failing
    # closed. INPUT/FORWARD may never be relaxed to ACCEPT after a failed apply.
    safe_start = fw.find("func (fm *FirewallManager) ApplySafeMode")
    safe_end = fw.find("func (fm *FirewallManager) ApplyRules", safe_start)
    safe = fw[safe_start:safe_end]
    forbid(safe, "DelTable", "fail-closed recovery", errors)
    require(safe, "conn.FlushChain(inputChain)", "fail-closed recovery input rebuild", errors)
    require(safe, "ChainPolicyDrop", "fail-closed recovery DROP policy", errors)
    require(safe, 'SystemMatch: "conntrack_invalid"', "fail-closed invalid-state drop", errors)
    require(safe, '"ips_input"', "fail-closed recovery IPS queue removal", errors)
    require(safe, "ListTables", "fail-closed recovery table preservation", errors)
    require(daemon, "applyFailClosedRecovery", "persisted fail-closed recovery activation", errors)

    # NAT is Gateway/IPv4 only, fully validated before one atomic batch. Port
    # forwards require both DNAT and a post-DNAT forward accept.
    require(fw, "compileNATRules", "NAT preflight", errors)
    require(fw, "NAT Port Forward %s is enabled in Host mode", "Host NAT rejection", errors)
    require(fw, "configured WAN is", "NAT WAN binding", errors)
    require(fw, "natForwardChainName", "NAT forward helper", errors)
    require(fw, "natForwardExpressions", "post-DNAT forward policy", errors)
    require(fw, "expr.NATTypeDestNAT", "DNAT", errors)
    require(fw, "&expr.Masq{}", "gateway masquerade", errors)
    require(fw, "Offset: 16, Len: 4", "post-DNAT IPv4 destination match", errors)
    require(validation, "validateSinglePort", "strict NAT port validation", errors)

    # IPv4/IPv6 blocklist sets and firewall rule construction remain active.
    require(fw, "blocklist_ipv4", "IPv4 blocklist set", errors)
    require(fw, "blocklist_ipv6", "IPv6 blocklist set", errors)
    require(fw, "addIPv6BlocklistRule", "IPv6 blocklist enforcement", errors)
    require(fw, "buildRuleVariants", "dual-stack firewall compiler", errors)

    # Seeded SSH/Web rules are ordinary operator-controlled firewall policy.
    # They may still bypass NFQUEUE while enabled, but must not be immutable or
    # receive hidden ordering ahead of threat-intelligence rules.
    forbid(fw, "Keep the immutable management paths ahead", "hidden anti-lockout ordering", errors)
    forbid(fw, "isAntiLockoutRule", "hidden anti-lockout identity", errors)
    require(fw, "isIPSRecoveryManagementRule", "management recovery NFQUEUE", errors)
    require(fw, "suricataQueueExpressions(0, false)", "strict NFQUEUE fail-closed", errors)
    require(fw, "replaceTerminalVerdictWithQueue(expressions, 1, true)", "LAN management recovery NFQUEUE", errors)
    require(fw, "ipsForwardChain", "Gateway NFQUEUE forwarding", errors)

    # Source frontend and the actually embedded build must both enforce Host
    # restrictions and signature-based synchronization.
    require(fw_ui, "runtimeStatus.value.synchronized", "firewall source runtime sync", errors)
    require(fw_ui, "Encaminhamento é exclusivo do modo Gateway", "firewall source Host guard", errors)
    require(fw_view, ':disabled="runtimeStatus.mode === \'host\'"', "firewall source disabled forward tab", errors)
    require(built_fw, "Encaminhamento disponível apenas no modo Gateway", "embedded firewall Host guard", errors)
    require(built_fw, "synchronized===!0", "embedded firewall runtime sync", errors)
    forbid(built_fw, "def-ssh", "embedded SSH immutability", errors)
    forbid(built_fw, "def-web", "embedded web immutability", errors)
    require(built_fw, "system_match===`loopback`", "embedded loopback immutability", errors)
    require(built_fw, "system_match===`established_related`", "embedded state immutability", errors)
    forbid(built_fw, "return!!e.system_match", "embedded blanket system_match lock", errors)
    require(nat_ui, "Port Forward não pode ser habilitado no modo Host", "NAT source Host guard", errors)
    require(nat_view, "NAT não sincronizado", "NAT source sync banner", errors)
    require(built_nat, "NAT não sincronizado", "embedded NAT sync banner", errors)
    require(built_nat, "Port Forward não pode ser habilitado no modo Host", "embedded NAT Host guard", errors)

    # IDS/IPS sub-tabs must never collapse vertically when feed warnings or
    # alerts expand the page. Horizontal overflow is allowed locally.
    require(ids_css, "flex: 0 0 auto;", "IDS tab non-shrink", errors)
    require(ids_css, "overflow-y: hidden;", "IDS tab vertical clipping guard", errors)
    require(built_ids_css, "flex:none", "embedded IDS tab non-shrink", errors)
    require(built_ids_css, "overflow:auto hidden", "embedded IDS tab vertical clipping guard", errors)

    if errors:
        for error in errors:
            print("FAIL:", error)
        sys.exit(1)
    print("PASS: Firewall/NAT desired state, rollback, dual-stack sets, NFQUEUE and IDS tab invariants are present")


if __name__ == "__main__":
    main()

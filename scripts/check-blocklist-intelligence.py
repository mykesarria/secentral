#!/usr/bin/env python3
"""Regression guardrails for DNS blocklist scope preservation and source formats."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")

def require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"FAIL: {message}")

manager = read("internal/blocklist/manager.go")
tests = read("internal/blocklist/manager_test.go")
api = read("internal/api/handlers.go")
netmain = read("cmd/netdaemon/main.go")
dispatcher = read("cmd/netdaemon/dispatcher.go")
ui = read("webui/src/features/dns/DnsView.vue")
dns_assets = sorted((ROOT / "cmd/manager/web/app/assets").glob("DnsView-*.js"))
require(len(dns_assets) == 1, f"expected one compiled DNS chunk, found {len(dns_assets)}")
embedded = dns_assets[0].read_text(encoding="utf-8", errors="replace")
docs = read("docs/features/blocklists.md")

require("scopeExact" in manager and "scopeDescendants" in manager and "scopeSubtree" in manager,
        "DNS policy no longer models exact, descendants-only and subtree scopes separately")
require("BlockDescendants" in manager and "PassthruDescendants" in manager,
        "RPZ policy cannot preserve wildcard-only block/PASSTHRU semantics")
require("CoveredByDescendants" in manager and "strict descendant" in manager,
        "descendants-only coverage guard is missing")
require("case FormatDomainsWildcard:" in manager and "scope = scopeDescendants" in manager,
        "explicit wildcard domains are not preserved as descendants-only")
require("for _, domain := range blockDescendants" in manager and 'fmt.Fprintf(w, "*.%s CNAME .\\n", domain)' in manager,
        "RPZ writer no longer emits wildcard-only owners for descendants-only policy")
require('URL:      "https://big.oisd.nl/unbound"' in manager and "Format:   FormatUnbound" in manager,
        "built-in OISD Big is not using the official Unbound feed")
require("parseUnboundLocalZoneRule" in manager and "local-zone:" in manager,
        "Unbound local-zone feed parser is missing")
require("parseRegexDNSRules" in manager and "skipContextual" in manager,
        "conservative DNS-reducible regex ingestion is missing")
require('"domains_wildcard": true' in api and '"regex": true' in api and '"unbound": true' in api,
        "Manager API does not accept the new DNS list formats")
require('case "domains_wildcard", "domainswild", "wildcard":' in netmain and 'case "unbound":' in netmain,
        "Net-Daemon does not map the new list formats")
require('"dns_block_descendants"' in dispatcher,
        "Net-Daemon update telemetry does not expose descendants-only policy count")
require("value: 'domains_wildcard'" in ui and "value: 'unbound'" in ui and "value: 'regex'" in ui,
        "Vue DNS list form does not expose explicit wildcard/Unbound/regex formats")
require("domains_wildcard" in embedded and "dns-new-list-format" in embedded,
        "embedded DNS bundle is not synchronized with the source format selector")
for test_name in (
    "TestPlainDomainsPreserveExactAndExplicitWildcard",
    "TestWildcardDomainsNeverBroadenApex",
    "TestDeclaredWildcardFeedBareDomainMeansSubtree",
    "TestUnboundLocalZoneParserPreservesBlockingZoneSemantics",
    "TestRegexParserOnlyCompilesProvablyEquivalentDNSRules",
    "TestBrowserExceptionsSplitSubtreeWithoutConflictingRPZOwners",
    "TestProtectedExactSplitsSubtreeInsteadOfDiscardingDescendants",
    "TestProtectedApexDoesNotCancelDescendantsOnlyBlock",
    "TestOISDBuiltinUsesOfficialUnboundFeed",
):
    require(test_name in tests, f"missing blocklist regression test {test_name}")
require("*.facebook.com" in docs and "apex remains untouched" in docs,
        "blocklist documentation no longer states the no-broadening wildcard invariant")

print("PASS: blocklist exact/descendants/subtree semantics, OISD Unbound feed, safe regex and UI contracts")

#!/usr/bin/env python3
"""Regression checks for the restored Connections screen and DNS upgrades."""
from __future__ import annotations

from pathlib import Path
import os
import re
import sys

ROOT = Path(__file__).resolve().parents[1]


def fail(message: str) -> None:
    print(f"FAIL: {message}", file=sys.stderr)
    raise SystemExit(1)


def require(text: str, needle: str, label: str) -> None:
    if needle not in text:
        fail(label)


def reject(text: str, needle: str, label: str) -> None:
    if needle in text:
        fail(label)


backend = (ROOT / "internal/api/connections.go").read_text()
backend_tests = (ROOT / "internal/api/connections_test.go").read_text()
identity_backend = (ROOT / "internal/api/connection_identity.go").read_text()
identity_tests = (ROOT / "internal/api/connection_identity_test.go").read_text()
view = (ROOT / "webui/src/features/connections/ConnectionsView.vue").read_text()
composable = (ROOT / "webui/src/features/connections/useConnections.ts").read_text()
css = (ROOT / "webui/src/features/connections/connections.css").read_text()
store_connections = (ROOT / "internal/store/connections.go").read_text()
store_schema = (ROOT / "internal/store/sqlite.go").read_text()
flowlogger = (ROOT / "cmd/manager/flowlogger.go").read_text()
process_resolver = (ROOT / "internal/netlink/process.go").read_text()
dnswire = (ROOT / "internal/dnsobserver/dnswire.go").read_text()
dnswire_tests = (ROOT / "internal/dnsobserver/dnswire_test.go").read_text()
firewall_event_model = (ROOT / "internal/model/firewall_event.go").read_text()
firewall_event_rules = (ROOT / "internal/netlink/firewall_event_rules.go").read_text()
firewall_event_collector = (ROOT / "cmd/netdaemon/firewall_events.go").read_text()
firewall_event_tests = (ROOT / "cmd/netdaemon/firewall_events_test.go").read_text()
firewall_event_store = (ROOT / "internal/store/firewall_events.go").read_text()
firewall = (ROOT / "internal/netlink/firewall.go").read_text()

# Keep the valid backend improvement: live connections must be eligible for
# promotion from PTR/low to Unbound/medium and dnstap/high without downgrade.
require(
    backend,
    "candidate := h.resolveConnectionDNS(*conn, state.FirstSeen)",
    "live connections do not re-evaluate DNS correlation",
)
require(
    backend,
    "resolution := preferDNSResolution(state.DNS, candidate)",
    "DNS confidence upgrade policy is not applied",
)
for confidence in ("high", "medium", "low"):
    require(backend, f'case "{confidence}":', f"missing DNS confidence rank: {confidence}")
require(
    backend_tests,
    "TestPreferDNSResolutionUpgradesConfidenceWithoutDowngrade",
    "DNS confidence regression test is missing",
)
require(backend, "normalizeDNSResolution", "DNS names are not normalized before exposure")
require(backend, "UnboundLastError", "Unbound cache failures are not exposed to the UI")
require(backend_tests, "TestNormalizeDNSResolutionUsesAliasAndClearsOrphanConfidence", "DNS name invariant test is missing")
require(backend, "displayablePTRName", "synthetic PTR aliases are not filtered")
require(backend_tests, "TestDisplayablePTRNameRejectsSyntheticResolverAliases", "synthetic PTR regression test is missing")
require(backend, "LocalHost", "live Connections API does not expose the protected host name")
for field in ("RemoteHost", "RemoteHostSource", "RemoteHostConfidence"):
    require(backend, field, f"live Connections API does not expose {field}")
require(identity_backend, "buildHostIdentityIndex", "device/DHCP host identity index is missing")
require(identity_backend, "StartHostIdentityWorker", "background host identity refresh is missing")
require(identity_backend, "preferHostIdentity", "host identity confidence policy is missing")
require(identity_backend, "displayableRemoteHostName", "synthetic host aliases are not filtered")
require(identity_tests, "TestPreferHostIdentityDoesNotDowngradeTrustedNames", "host identity downgrade test is missing")
require(identity_tests, "TestBuildHostIdentityIndexUsesLiveIPMACBindingAndDHCP", "DHCP/device identity test is missing")
require(identity_tests, "TestSplitStoredConnectionNameSeparatesDomainAndHost", "history hostname/domain split test is missing")
require(backend, "resolveForwardDNSInfo", "domain correlation is not separated from PTR host identity")
require(backend, "hostCandidate := h.resolveRemoteHost", "remote hostname enrichment is missing")
require(
    backend,
    "domain, identity := splitStoredConnectionName(entry.DstHost, entry.DNSSource, entry.DNSConfidence)",
    "history hostname/domain split uses an invalid short declaration or was removed",
)
require(backend, "entry.Domain = domain", "history domain assignment is missing after identity split")

netdaemon = "\n".join(
    path.read_text()
    for path in sorted((ROOT / "cmd/netdaemon").glob("*.go"))
    if not path.name.endswith("_test.go")
)
manager = (ROOT / "cmd/manager/main.go").read_text()
ipc_client = (ROOT / "internal/ipc/client.go").read_text()
netlink_connections = (ROOT / "internal/netlink/conntrack.go").read_text()
require(netdaemon, "verifySystemDNSUsesUnbound", "Unbound activation does not verify resolver ownership")
require(netdaemon, "reconcileUnboundRuntime", "active Unbound runtime is not reconciled after Manager restart")
require(ipc_client, '"reconcile_unbound"', "Manager IPC lacks Unbound runtime reconciliation")
require(manager, "ReconcileUnboundRuntime", "Manager startup does not reconcile Unbound and dnstap")
require(netdaemon, "ensureUnboundRuntime", "Unbound runtime drift is not repaired after a WAN reconnect")
require(ipc_client, '"ensure_unbound"', "Manager IPC lacks lightweight Unbound convergence")
require(manager, "monitorUnboundRuntime", "Manager does not monitor resolver drift after WAN reconnects")
require(netdaemon, "prepareUnbound(ctx, config, true)", "boot reconciliation does not regenerate Unbound from persisted desired state")
require(netdaemon, "configureResolvedLink", "systemd-resolved per-link DNS takeover is missing")
require(netdaemon, '"domain", iface, "~."', "systemd-resolved route-all domain is missing")
require(netdaemon, '"revert", iface', "systemd-resolved per-link rollback is missing")
require(netlink_connections, "hostProcessResolver.IsListening(protocol, clientIP, clientPort)", "host listener direction correction is missing")
require(dnswire, "parseSVCBAddressHints", "HTTPS/SVCB address hints are not available to dnstap correlation")
require(dnswire, "dnsTypeHTTPS", "modern HTTPS DNS records are not decoded")
require(dnswire_tests, "TestParseDNSResponseIndexesHTTPSAddressHints", "HTTPS/SVCB dnstap regression test is missing")
require(composable, "externalDoTConnectionCount", "Connections does not explain direct encrypted DNS flows")
require(composable, "isDNSCorrelationEligible", "Connections does not distinguish DNS-eligible application flows")
require(composable, "connection.dns_flow", "DNS resolver flows can still pollute the correlation denominator")
require(composable, "externalClassicDNSCount", "Connections does not expose classic DNS bypass from LAN clients")
require(backend, "AntiBypassConfigured", "Connections API omits persisted DNS anti-bypass desired state")
require(backend, "AntiBypassReady", "Connections API omits effective DNS anti-bypass runtime state")
require(netlink_connections, "DNSAntiBypassReady", "Net-Daemon connection snapshot omits effective DNS policy state")

# Gateway DNS enforcement is real kernel state, independent from the UI flag.
# Classic DNS is transparently redirected to local Unbound and encrypted
# port-based bypass is logged and blocked before permissive forward rules.
for token in (
    "ApplyDNSPolicy",
    "dnsInputChainName",
    '"dns_input"',
    "dnsRedirectChainName",
    '"dns_redirect"',
    "dnsForwardChainName",
    '"dns_forward"',
    "&expr.Redir{RegisterProtoMin: 1}",
    'DstPort: "853"',
    'SystemMatch: "lan_ingress"',
    "DNSPolicyStatus",
    "DNSDoTLANPolicyStatus",
    "policy.DoTLAN",
    'SystemMatch: "lan_interface"',
):
    require(firewall, token, f"DNS anti-bypass firewall invariant missing: {token}")
dns_jump_pos = firewall.find("dnsForwardChain.Name")
default_gateway_pos = firewall.find("// Default gateway fallback.")
if dns_jump_pos < 0 or default_gateway_pos < 0 or dns_jump_pos > default_gateway_pos:
    fail("DNS anti-bypass jump does not precede permissive Gateway fallback")

# nftables decisions are packet events, not fabricated conntrack rows. Logging
# must be rate-limited in a separate rule so exceeding the telemetry rate can
# never bypass the enforcement verdict.
require(firewall_event_model, "FirewallNFLogGroup uint16 = 100", "dedicated SECENTRAL NFLOG group is missing")
require(firewall_event_rules, "firewallEventLogExpressions", "nftables event logging expressions are missing")
require(firewall_event_rules, "firewallEventMatch", "logging rule is not separated from its terminal verdict")
require(firewall_event_rules, "expr.Limit", "nftables event logging lacks an in-kernel rate limit")
require(firewall_event_rules, "expr.Log", "nftables event logging does not emit NFLOG")
require(firewall_event_collector, "nflog.Open", "Net-Daemon does not consume the NFLOG group")
require(firewall_event_collector, "firewallEventWindow   = 10 * time.Second", "firewall events are not aggregated in bounded windows")
require(firewall_event_collector, "parseFirewallIPv4", "IPv4 firewall event decoder is missing")
require(firewall_event_collector, "parseFirewallIPv6", "IPv6 firewall event decoder is missing")
require(firewall_event_collector, "Tentativa TCP SYN bloqueada", "TCP reconnaissance probe identification is missing")
require(firewall_event_tests, "TestFirewallEventCollectorAggregatesTenSecondWindow", "firewall event aggregation regression test is missing")
require(store_schema, "CREATE TABLE IF NOT EXISTS firewall_events", "firewall event history table is missing")
require(firewall_event_store, "UpsertFirewallEvent", "firewall events are not persisted idempotently")
require(flowlogger, "snapshot.FirewallEvents.Events", "FlowLogger does not persist NFLOG events")
require(view, "conn-source-filter", "Connections source filter is missing")
require(view, "Bloqueios (NFLOG)", "Connections source filter does not identify nftables events")
require(view, "Combinar as duas fontes", "Connections source filter does not expose the combined view")
require(view, "conn-row-firewall-event", "firewall event rows are not visually identified")
require(composable, "normalizeFirewallEvent", "NFLOG events are not normalized for the Connections table")
require(composable, "connection.record_type === 'firewall_event'", "firewall event behavior is not separated from conntrack rows")

# Restore the validated table DOM and the BASE semantic contract.
# "Destino remoto" is a network endpoint column: IPv4/IPv6 + port only.
# DNS names, hostnames and service identity belong exclusively to
# "Identidade / serviço". TransitionGroup changes table layout in browsers
# and was not present in the functional baseline.
require(view, '<tbody id="conn-body">', "plain connection table body is missing")

# The page owns vertical scrolling. The table wrapper may scroll horizontally,
# but must chain vertical wheel/trackpad movement back to the page at its limits.
page_scroll_blocks = re.findall(r"#page-connections\s*\{([^}]*)\}", css, re.S)
if not any("overflow-y: auto;" in block for block in page_scroll_blocks):
    fail("Connections page no longer owns vertical scrolling")
table_scroll_blocks = re.findall(r"#page-connections\s+\.conn-table-scroll\s*\{([^}]*)\}", css, re.S)
if not any(
    "overflow: auto;" in block
    and "overscroll-behavior-x: contain;" in block
    and "overscroll-behavior-y: auto;" in block
    for block in table_scroll_blocks
):
    fail("Connections table scroll no longer preserves horizontal containment with vertical scroll chaining")
reject(view, "TransitionGroup", "connection rows are still wrapped in TransitionGroup")
reject(view, 'ref="tableScroll"', "nested table-scroll controller is still present")
require(view, "'Destino remoto'", "BASE remote endpoint header is missing")
require(view, "'Origem observada'", "firewall event source header is missing")
require(view, "'Destino observado'", "firewall event destination header is missing")
require(view, '<th>Identidade / serviço</th>', "BASE identity/service header is missing")
reject(view, '<th>Dispositivo remoto</th>', "bugged remote-device header returned")
reject(view, '<th>Domínio / serviço</th>', "bugged domain/service header returned")
require(view, "remoteEndpoint(connection)", "remote endpoint no longer renders IP/port only")
require(view, "eventSourceEndpoint(connection)", "firewall event source does not render the original packet endpoint")
require(view, "eventDestinationEndpoint(connection)", "firewall event destination does not render the original packet endpoint")
reject(view, "connection.remote_host || connection.remote_ip", "remote endpoint column mixes hostname with IP")
reject(view, "connection.local_host || 'este equipamento'", "local hostname is being repeated in the primary table")
require(view, "connection.domain ||", "identity column no longer prioritizes correlated DNS domain")
require(view, "connection.remote_host ||", "identity column no longer falls back to remote hostname")
require(view, "'Sem identidade associada'", "identity fallback text is missing")
require(view, "hostSourceLabel(connection)", "remote hostname provenance is not available in identity/service")
require(view, "dnsSourceLabel(connection)", "DNS provenance is not available in identity/service")
require(composable, "'RemoteHost'", "CSV export does not include the remote hostname diagnostic")
require(composable, "'ProcessName'", "CSV export does not preserve process identity")
require(composable, "connection.remote_host", "frontend search no longer includes remote hostname")

# Remote sorting follows the endpoint semantics instead of host identity.
remote_sort = re.search(r"case 'remote':\s*return ([^\n]+)", composable)
if not remote_sort or "left.remote_ip.localeCompare(right.remote_ip)" not in remote_sort.group(1):
    fail("remote sort no longer follows RemoteIP only")

# Preserve the original 23-column CSV contract first; append diagnostics after
# LastSeen so existing consumers keep stable positions while new data survives.
base_csv_headers = [
    "Mode", "Direction", "Protocol", "ClientIP", "ClientPort", "RemoteIP",
    "RemotePort", "ServicePort", "Domain", "DNSAliases", "DNSQueryType",
    "DNSSource", "DNSConfidence", "PolicyStatus", "PolicySource",
    "PolicyName", "Service", "State", "NAT", "BytesUp", "BytesDn",
    "FirstSeen", "LastSeen",
]
positions = []
for header in base_csv_headers:
    marker = f"'{header}'"
    pos = composable.find(marker)
    if pos < 0:
        fail(f"BASE CSV header is missing: {header}")
    positions.append(pos)
if positions != sorted(positions):
    fail("BASE CSV header order changed")
last_seen_pos = positions[-1]
for appended in ("RemoteHost", "RemoteHostSource", "RemoteHostConfidence", "LocalHost", "ProcessName"):
    pos = composable.find(f"'{appended}'")
    if pos < last_seen_pos:
        fail(f"diagnostic CSV field was inserted into the BASE contract: {appended}")

# Historical rows are immutable observations: never relabel an old IP with the
# hostname currently assigned to that address.
get_history = backend[backend.find("func (h *ConnectionsHandler) GetHistory"):]
require(get_history, "splitStoredConnectionName", "history no longer separates stored hostname/domain")
reject(get_history, "h.resolveRemoteHost(entry.RemoteIP)", "history relabels old rows using the current IP identity")

# SQL domain filters/aggregations must distinguish real DNS correlation from
# host identity sources such as PTR/DHCP.
require(store_connections, "connectionHostIdentitySourceSQL", "source-aware hostname/domain SQL classifier is missing")
require(store_connections, "connectionStoredDomainSQL", "top-connections aggregation lacks source-aware domain projection")
require(store_connections, "WHEN TRIM(COALESCE(remote_host, '')) <> '' THEN ''", "explicit remote hostname can leak into DNS-domain aggregations")
require(store_connections, "connectionStoredDomainSQL()+`) <> ''`", "DomainOnly is not driven by the canonical stored-domain projection")

# Phase 2: historical persistence must retain the application DNS destination
# and the peer hostname at the same time. dst_host remains legacy compatibility
# only; new rows get independent columns and observation timestamps.
for column in (
    "domain TEXT NOT NULL DEFAULT ''",
    "remote_host TEXT NOT NULL DEFAULT ''",
    "remote_host_source TEXT NOT NULL DEFAULT ''",
    "remote_host_confidence TEXT NOT NULL DEFAULT ''",
    "remote_host_observed_at TEXT NOT NULL DEFAULT ''",
    "local_host TEXT NOT NULL DEFAULT ''",
    "dns_observed_at TEXT NOT NULL DEFAULT ''",
):
    require(store_schema, column, f"connection history schema is missing {column}")
for field in ("Domain:", "RemoteHost:", "RemoteHostSource:", "RemoteHostConfidence:", "LocalHost:"):
    require(flowlogger, field, f"FlowLogger does not persist independent identity field {field}")
require(flowlogger, "connection.DNSObservedAt", "FlowLogger drops DNS observation time")
require(flowlogger, "connection.RemoteHostObservedAt", "FlowLogger drops remote-host observation time")
require(flowlogger, "StopAndFlush", "FlowLogger does not flush active connections on graceful shutdown")
require(get_history, '"dns_correlation": h.currentDNSCorrelationInfo()', "historical Connections response omits live DNS-correlation health")
require(backend, "func (h *ConnectionsHandler) currentDNSCorrelationInfo()", "DNS correlation status is duplicated or unavailable to history")

# Process attribution is diagnostic and must never hold /api/connections while
# scanning a desktop-sized /proc tree. The last good ownership map is served
# while one background refresh runs. PTR enrichment stays globally bounded.
require(process_resolver, "processCacheTTL = 10 * time.Second", "process resolver cache is too short for Connections polling")
require(process_resolver, "r.refreshing = true", "process ownership refresh has no in-flight guard")
require(process_resolver, "go func()", "process ownership refresh still blocks Connections polling")
require(process_resolver, 'os.Readlink(filepath.Join(processDir, "exe"))', "truncated /proc comm names are not recoverable from exe")
require(backend, "ptrLookupConcurrency = 16", "PTR enrichment has no bounded global concurrency")

# The original pagination remains available whenever there is more than one
# page and retains the complete first/previous/numbered/next/last controls.
pagination_start = view.find('<nav\n        v-if="totalPages > 1"')
if pagination_start < 0:
    fail("connection pagination navigation is missing or is not tied to totalPages > 1")
pagination_tag_end = view.find(">", view.find('class="conn-table-pagination"', pagination_start))
if pagination_tag_end < 0:
    fail("connection pagination opening tag is malformed")
for needle, label in (
    ("Página {{ currentPage.toLocaleString('pt-BR') }} de", "page summary is missing"),
    ('aria-label="Primeira página"', "first-page control is missing"),
    ('aria-label="Página anterior"', "previous-page control is missing"),
    ('aria-label="Próxima página"', "next-page control is missing"),
    ('aria-label="Última página"', "last-page control is missing"),
    ("v-for=\"link in connectionPageLinks\"", "numbered page links are missing"),
):
    require(view, needle, label)

for limit in (50, 100, 250, 500):
    require(view, f"{{ value: {limit}, label: '{limit} linhas' }}", f"page-size option {limit} is missing")

reject(composable, "paginationSummary", "R8 pagination replacement remains in the composable")
reject(composable, "tableScroll", "R8 nested scrolling remains in the composable")
require(composable, "currentPage.value = Math.min(", "baseline page navigation is missing")
require(composable, "address.includes(':') ? `[${address}]:${port}`", "IPv6 endpoint formatting is ambiguous when a port is present")

# The page itself owns vertical scrolling. The table wrapper provides only the
# horizontal overflow required by the 1320px table; it must not create a second
# bounded vertical viewport or sticky header.
scroll_match = re.search(r"\.conn-table-scroll\s*\{([^}]*)\}", css, re.S)
if not scroll_match:
    fail("connection table scroll rule is missing")
scroll_rule = scroll_match.group(1)
require(scroll_rule, "overflow: auto", "connection table overflow is missing")
for forbidden in ("max-height", "min-height", "scrollbar-gutter", "position:"):
    if forbidden in scroll_rule:
        fail(f"connection table restored flow contains forbidden declaration: {forbidden}")

reject(css, "#page-connections.page.active", "Connections still overrides the global page scroller")
reject(css, "position: sticky", "connection table header is still sticky")
require(css, ".conn-table {\n  min-width: 1320px;", "baseline table width is missing")
require(css, ".conn-table-pagination {", "pagination styling is missing")
require(css, "overscroll-behavior-y: auto", "connection table blocks vertical wheel chaining to the page")
reject(css, "overscroll-behavior: contain", "connection table still traps vertical wheel scrolling at its boundary")


# The current build must point at one real entry module. Relative imports are
# validated separately by check-asset-graph.mjs, so no stale import-map alias or
# fallback HTML is accepted here.
index_html = (ROOT / "cmd/manager/web/app/index.html").read_text()
entry_match = re.search(r'<script[^>]+type="module"[^>]+src="/app/assets/([^"]+\.js)(?:\?[^\"]*)?"', index_html)
if not entry_match:
    fail("embedded frontend entry module is missing")
entry_name = entry_match.group(1)
entry = ROOT / "cmd/manager/web/app/assets" / entry_name
if not entry.is_file():
    fail("embedded frontend entry module does not exist")

# When a fresh frontend build is present, verify the emitted Connections chunk
# too. Source-only validation remains useful before the VM build.
assets = ROOT / "cmd/manager/web/app/assets"
js_chunks = sorted(assets.glob("ConnectionsView-*.js"))
css_chunks = sorted(assets.glob("ConnectionsView-*.css"))
if (js_chunks or css_chunks) and os.environ.get("SECENTRAL_SKIP_COMPILED_CHECK") != "1":
    if len(js_chunks) != 1 or len(css_chunks) != 1:
        fail("expected exactly one compiled Connections JS and CSS chunk")
    compiled_js = js_chunks[0].read_text()
    compiled_css = css_chunks[0].read_text()
    for needle, label in (
        ("conn-table-pagination", "compiled pagination navigation is missing"),
        ("Primeira página", "compiled first-page control is missing"),
        ("Última página", "compiled last-page control is missing"),
        ("500 linhas", "compiled page-size controls are incomplete"),
        ("Destino remoto", "compiled BASE remote endpoint header is missing"),
        ("Identidade / serviço", "compiled BASE identity/service header is missing"),
        ("Sem identidade associada", "compiled identity fallback is missing"),
        ("remote_host", "compiled remote hostname diagnostic support is missing"),
        ("RemoteHost", "compiled CSV hostname fields are missing"),
        ("ProcessName", "compiled CSV process fields are missing"),
        ("Cache do Unbound indisponível", "compiled Unbound diagnostic state is missing"),
		("Eventos do firewall", "compiled nftables source filter is missing"),
		("NFTABLES", "compiled firewall event identification is missing"),
    ):
        require(compiled_js, needle, label)
    reject(compiled_js, "Dispositivo remoto", "compiled bugged remote-device header returned")
    reject(compiled_js, "Domínio / serviço", "compiled bugged domain/service header returned")
    reject(compiled_js, "paginationSummary", "compiled R8 pagination replacement remains")
    reject(compiled_js, 'color:`neutral`,precision:0', "compiled Connections chart still emits invalid CSS color 'neutral'")
    compact_css = compiled_css.replace(" ", "")
    bounded = re.search(r"\.conn-table-scroll\{[^}]*max-height", compact_css)
    if bounded:
        fail("compiled Connections CSS still bounds the table vertically")
    sticky = re.search(r"\.conn-table(?:thead)?[^{}]*\{[^}]*position:sticky", compact_css)
    if sticky:
        fail("compiled Connections CSS still has a sticky table header")

print("PASS: Connections, NFLOG, pagination, DNS and host-identity invariants")

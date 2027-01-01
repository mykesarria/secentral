#!/usr/bin/env python3
from __future__ import annotations

import re
from pathlib import Path

from embedded_assets import embedded_entrypoint, unique_embedded_asset

ROOT = Path(__file__).resolve().parents[1]


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"FAIL: {message}")


nm = read("cmd/netdaemon/unbound_networkmanager.go")
resolver = read("cmd/netdaemon/unbound_system.go")
managed = read("cmd/netdaemon/managed_services.go")
manager = read("cmd/manager/main.go")
flow = read("cmd/manager/flowlogger.go")
conn = read("webui/src/features/connections/connections.utils.ts")
http = read("webui/src/shared/api/http.ts")
session_activity = read("webui/src/shared/auth/sessionActivity.ts")
index_html = read("cmd/manager/web/app/index.html")

# NetworkManager is a direct, bounded controller integration, never a shell.
require('exec.CommandContext(cmdCtx, path, args...)' in nm, "nmcli must use argv-based exec.CommandContext")
require('sh -c' not in nm and 'bash -c' not in nm and 'CommandContext(cmdCtx, "sh"' not in nm,
        "NetworkManager resolver path must not invoke a shell")
for token in (
    'GENERAL.CON-UUID',
    'ipv4.dns',
    '127.0.0.1',
    'ipv4.ignore-auto-dns',
    '"yes"',
    '"device", "reapply"',
    'decoder.DisallowUnknownFields()',
    'tmp.Chmod(0600)',
    'networkmanager-dns.json',
    'restoreNetworkManagerDNSState',
):
    require(token in nm, f"NetworkManager resolver invariant missing: {token}")

# Preserve the proven systemd-resolved path and only fall back to NM afterwards.
resolved_pos = resolver.find('if systemdUnitLoaded(ctx, "systemd-resolved.service")')
nm_pos = resolver.find('activeNetworkManagerConnection(ctx, d)')
require(resolved_pos >= 0 and nm_pos > resolved_pos,
        "systemd-resolved must retain precedence over the NetworkManager fallback")
require('mode == networkManagerResolverMode' in resolver, "NetworkManager resolver ownership marker is not restored")
require('restoreNetworkManagerDNSState' in resolver, "NetworkManager DNS restoration path is missing")

# Boot must tolerate both IPC socket startup and enabled-Unbound startup races,
# then keep converging resolver ownership after NetworkManager reconnects.
require('retryUnboundRuntimeReconcile(appCtx, daemonClient, dnsConfig)' in manager,
        "Manager boot must retry Unbound runtime reconciliation")
require('for attempt := 1; attempt <= 8; attempt++' in manager,
        "Unbound boot reconciliation retry must be bounded")
require('monitorUnboundRuntime(appCtx, daemonClient, db, connHandler)' in manager,
        "Manager must monitor Unbound desired state after boot")
require('const interval = 10 * time.Second' in manager,
        "Unbound drift monitor must use a bounded low-frequency interval")
require('client.EnsureUnboundRuntime(ctx, config)' in manager,
        "WAN reconnect convergence does not use the lightweight IPC path")
require('ServiceEnabled(ctx, "unbound")' in managed, "Unbound reconciliation must distinguish enabled from intentionally disabled")
require('context.WithTimeout(parent, 45*time.Second)' in manager,
        "enabled Unbound boot recovery must have a bounded end-to-end deadline")
for token in (
    'ResetFailedService(ctx, "unbound")',
    'StartService(ctx, "unbound")',
    'waitForUnbound(ctx)',
):
    require(token in managed, f"enabled Unbound self-recovery invariant missing: {token}")
require('restoreDNS(ctx, d)' in managed, "resolver ownership must be restored if enabled Unbound never becomes active")
require('prepareUnbound(ctx, config, true)' in managed,
        "Unbound boot reconciliation must regenerate managed files from SQLite desired state")
require('func (d *Dispatcher) ensureUnboundRuntime' in managed,
        "Net-Daemon lacks lightweight resolver convergence")
require('resolverConfiguredForLocalUnbound(ctx, d)' in managed,
        "resolver convergence does not inspect effective per-link DNS state")
for token in (
    'desiredDNSFirewallPolicy',
    'DoTLAN:     d.cfg.Mode.IsGateway() && strings.EqualFold',
    'setDNSFirewallPolicy(model.DNSFirewallPolicy{})',
    'dnsFirewallPolicyStatus()',
    'result.DoTLANReady = desiredPolicy.DoTLAN',
):
    require(token in managed, f"dynamic DoT firewall convergence invariant missing: {token}")

# Graceful Manager shutdown must flush active flow state before app teardown/DB close.
for token in ('context.WithCancel(context.Background())', 'l.wg.Wait()', 'func (l *FlowLogger) StopAndFlush() int', 'InsertConnectionLog'):
    require(token in flow, f"FlowLogger shutdown invariant missing: {token}")
flush_pos = manager.find('flowLogger.StopAndFlush()')
cancel_pos = manager.find('appCancel()', flush_pos)
require(flush_pos >= 0 and cancel_pos > flush_pos, "active flows must flush before application cancellation")

# PTR/host identity is independent from a DNS domain in both source and embedded chunk.
for token in ('remoteSourceIsHost', 'raw.remote_host_source', 'dstHostIsIdentity', '!dstHostIsIdentity ? legacyName'):
    require(token in conn, f"Connections identity invariant missing: {token}")
try:
    conn_chunk = unique_embedded_asset(ROOT, "ConnectionsView-*.js")
except AssertionError as error:
    raise SystemExit(f"FAIL: {error}") from error
conn_js = conn_chunk.read_text(encoding="utf-8")
require('remote_host_source' in conn_js and 'dhcp-reservation' in conn_js and 'network-device' in conn_js,
        "embedded Connections chunk does not preserve independent remote-host identity sources")
require('SECENTRAL_identityName(e.domain)||(!d?u:``)' not in conn_js,
        "embedded Connections chunk still promotes legacy PTR dst_host into Domain")

# A 401 must tear down the SPA once and prevent new API calls while navigation is pending.
require('let sessionExpiryHandled = false' in http, "session expiry latch missing")
require('expireSession(reason)' in http, "session expiry must delegate to the activity controller")
require('const destination = `/?reason=${reason}`' in session_activity,
        "session expiry navigation must preserve its cause")
require('window.location.replace(destination)' in session_activity,
        "session expiry must perform a real navigation")
require('showAuthExpired' not in http, "legacy in-place auth-expired overlay must not keep pollers mounted")
api_fetch = http.split('export async function apiFetch', 1)[-1]
request_pos = api_fetch.find('let response = await request')
fast_fail_pos = api_fetch.find('if (sessionExpiryHandled)')
require(fast_fail_pos >= 0 and request_pos > fast_fail_pos,
        "expired session must fail before issuing another fetch")

assets = ROOT / "cmd/manager/web/app/assets"

try:
    main_chunk = embedded_entrypoint(ROOT)
except AssertionError as error:
    raise SystemExit(f"FAIL: embedded runtime entrypoint is missing or ambiguous: {error}") from error
main_js = main_chunk.read_text(encoding="utf-8")
http_chunks = sorted(path for path in assets.glob("http-*.js") if path.is_file())
require(len(http_chunks) <= 1, f"expected at most one embedded HTTP chunk, found {len(http_chunks)}")
# Vite may keep the small shared HTTP module inside the entrypoint instead of
# emitting a separate chunk. In either layout the production runtime must keep
# the session-expiry redirect behaviour.
http_chunk = http_chunks[0] if http_chunks else main_chunk
http_js = http_chunk.read_text(encoding="utf-8")
require('/?reason=' in http_js and 'window.location.replace(' in http_js,
        "embedded HTTP runtime lacks fail-fast session expiry navigation with cause")
require('showAuthExpired' not in http_js, "embedded HTTP runtime still contains the legacy auth overlay")
require(conn_chunk.name in main_js, "embedded main entrypoint does not reference the active Connections chunk")
if http_chunks:
    require(http_chunk.name in main_js, "embedded main entrypoint does not reference the active HTTP runtime")
require(main_chunk.name in index_html, "index.html does not reference the active main entrypoint")

print("PASS: Phase 8 runtime follow-up invariants (NetworkManager DNS, boot reconciliation, flow history, DNS identity and auth lifecycle) hold")

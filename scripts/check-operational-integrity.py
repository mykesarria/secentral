#!/usr/bin/env python3
"""Regression checks for cross-module operational/data integrity hardening."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"FAIL: {message}")


logs_css = read("webui/src/features/logs/logs.css")
dashboard_css = read("webui/src/generated/styles/dashboard.css")
logs_view = read("webui/src/features/logs/LogsView.vue")
metrics = read("internal/netlink/metrics.go")
metrics_test = read("internal/netlink/metrics_test.go")
dispatcher = read("cmd/netdaemon/dispatcher.go")
metric_roles = read("cmd/netdaemon/metrics_integrity.go")
dash_utils = read("webui/src/features/dashboard/dashboard.utils.ts")
dash_runtime = read("webui/src/features/dashboard/useDashboard.ts")
connections = read("internal/store/connections.go")
connections_api = read("internal/api/connections.go")
schema = read("internal/store/sqlite.go")
dns_store = read("internal/store/dns.go")
dns_api = read("internal/api/handlers.go")
net_store = read("internal/store/network.go")
store_integrity = read("internal/store/integrity.go")
audit_store = read("internal/store/users.go")
flowlogger = read("cmd/manager/flowlogger.go")
maintenance = read("internal/api/settings_maintenance.go")
settings_security = read("internal/api/settings_security.go")
ids = read("internal/api/ids.go")
manager_sysctl = read("cmd/netdaemon/maintenance.go")
installer = read("installer/install.sh")

# Audit layout must be allowed to shrink inside the app shell.
for token in ("#page-logs {", "min-width: 0;", "grid-template-columns: repeat(5, minmax(0, 1fr));", "@media (max-width: 520px)"):
    require(token in logs_css, f"Audit responsive layout invariant missing: {token}")
require(".main {" in dashboard_css and "min-width: 0;" in dashboard_css,
        "main flex item must be shrinkable so Audit cards are not clipped")
for label in ("EVENTOS EXIBIDOS", "ERROS VISÍVEIS", "AVISOS VISÍVEIS", "AÇÕES VISÍVEIS VIA PAINEL"):
    require(label in logs_view, f"Audit bounded-summary semantics missing: {label}")

# Live metrics must remain monotonic, serialized and truthful about interface role/speed.
for token in ("collectMu", "monotonicDelta", "readLinkSpeedMbps", "collectCachedHealth", "isWholeDiskDevice"):
    require(token in metrics, f"metrics integrity/performance invariant missing: {token}")
require("time.Sleep(100 * time.Millisecond)" not in metrics,
        "CPU sampling must not sleep inside every metrics request")
require("TestMonotonicDeltaRejectsCounterReset" in metrics_test and "TestIsWholeDiskDevice" in metrics_test,
        "metrics counter/device regression tests missing")
require("internalIfaces := d.connectionInternalInterfaces()" in dispatcher,
        "metrics payload must collect every managed internal interface")
require("decorateMetricInterfaces(m, internalIfaces)" in dispatcher,
        "metrics payload must decorate semantic roles for LANs and VLANs")
for role in ('"wan"', '"lan"', '"host"'):
    require(role in metric_roles, f"semantic interface role missing: {role}")
require("1000Mbps" not in dash_utils and "speedMbps || 1000" not in dash_runtime,
        "Dashboard must not invent a 1Gbps interface speed")

# Connections must use index-friendly timestamps and fail visibly if policy correlation cannot be loaded.
require("datetime(COALESCE" not in connections, "Connections range query still wraps indexed timestamp in datetime()")
require("idx_connection_logs_ts" in schema, "connection retention timestamp index missing")
require("loadCurrentPolicy" in connections_api and "applyCurrentPolicy" in connections_api,
        "Connections policy correlation controller missing")
require("load active policy for connection correlation" in connections_api and "failed to correlate connection policy" in connections_api,
        "Connections must not silently classify traffic if firewall/DNS policy loading fails")

# Desired-state JSON corruption must never silently become an empty configuration.
require("decodeStoredJSON" in net_store, "network desired-state records must use strict JSON decoding")
require("decodeStoredJSON" in store_integrity and "decode persisted" in store_integrity,
        "strict desired-state JSON decoder missing contextual corruption error")

# DNS desired state/runtime changes must be applied atomically enough to roll back on either-side failure.
require("INSERT INTO dns_overrides" in dns_store and "INSERT OR IGNORE INTO dns_overrides" not in dns_store,
        "duplicate DNS overrides must be surfaced instead of silently ignored")
for token in ("applyPersistedDNSPolicy", "runtime rollback also failed", "DNS override was not applied and has been rolled back", "DNS override removal was not applied and has been rolled back"):
    require(token in dns_api, f"DNS runtime/persistence rollback invariant missing: {token}")

# Audit verification should be cached briefly, retained automatically and maintenance must really check SQLite integrity.
for token in ("settingsAuditIntegrityCacheTTL", "InvalidateSettingsAuditIntegrityCache", "DeleteOldSettingsAudit"):
    require(token in audit_store, f"audit integrity/retention invariant missing: {token}")
require("DeleteOldSettingsAudit" in flowlogger, "automatic retention must prune persisted panel audit events")
require("cutoff.UnixMilli()" in maintenance, "dashboard metric retention must compare millisecond timestamps")
require("PRAGMA quick_check(1)" in maintenance and "Banco de dados íntegro" in maintenance,
        "database maintenance must perform a real SQLite quick_check before claiming integrity")

# Suricata configuration persistence must have a runtime rollback path.
require("rollbackRuntime" in ids and "previous Suricata runtime could not be restored" in ids,
        "IDS/IPS configuration must roll runtime back if persistence fails")

# OS network hardening should reject redirect/source-route behavior in both installer and reconciler.
for token in (
    "net.ipv4.conf.all.accept_redirects = 0",
    "net.ipv4.conf.all.accept_source_route = 0",
    "net.ipv6.conf.all.accept_redirects = 0",
    "net.ipv6.conf.all.accept_source_route = 0",
):
    require(token in manager_sysctl, f"runtime sysctl hardening missing: {token}")
    require(token in installer, f"installer sysctl hardening missing: {token}")
for key in (
    "net.ipv4.conf.default.rp_filter",
    "net.ipv4.conf.all.secure_redirects",
    "net.ipv4.conf.all.send_redirects",
    "net.ipv4.tcp_syncookies",
    "net.ipv4.conf.all.log_martians",
):
    require(key in settings_security, f"Settings kernel-health endpoint does not expose configured hardening: {key}")

print("PASS: operational integrity/performance invariants hold across Audit, Dashboard, Connections, DNS, IDS/IPS, SQLite and host sysctls")

#!/usr/bin/env python3
"""Static closure checks for semantic and tamper-evident audit coverage."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def text(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


errors: list[str] = []


def require(content: str, needle: str, label: str) -> None:
    if needle not in content:
        errors.append(label)


request_audit = text("internal/requestaudit/requestaudit.go")
for action in (
    "firewall.rule.state",
    "nat.rule.state",
    "dns.override.create",
    "dns.blocklists.update",
    "ids.rules.update",
    "network.interface.update",
    "network.route.update",
    "network.dhcp.update",
):
    require(request_audit, action, f"semantic action missing: {action}")
for forbidden in ("password", "token", "secret", "credential", "private_key", "api_key", "hash"):
    require(request_audit, f'"{forbidden}"', f"sensitive-field guard missing: {forbidden}")
require(request_audit, "allowedInputFields", "positive input allowlist missing")
require(request_audit, "len(raw) > 64*1024", "audit input size boundary missing")

schema = text("internal/store/sqlite.go")
for column in ("request_id", "outcome", "previous_hash", "event_hash"):
    require(schema, column, f"audit schema column missing: {column}")

store = text("internal/store/users.go")
require(store, "settingsAuditHash", "audit hash calculation missing")
require(store, "sha256.Sum256", "SHA-256 audit chain missing")
require(store, "VerifySettingsAudit", "audit chain verification missing")

handlers = text("internal/api/handlers.go")
for event in (
    "auth.login.success",
    "auth.login.rejected",
    "auth.session.refresh",
    "auth.session.refresh.rejected",
    "auth.logout",
):
    require(handlers, event, f"authentication audit event missing: {event}")
require(handlers, "firewallRuleAuditSummary", "firewall before/after audit missing")
require(handlers, "natRuleAuditSummary", "NAT before/after audit missing")

overview = text("internal/api/settings_audit.go")
require(overview, 'json:"requestId,omitempty"', "audit API correlation field missing")
require(overview, 'json:"outcome,omitempty"', "audit API outcome field missing")
require(overview, 'json:"integrity"', "audit API integrity summary missing")

view = text("webui/src/features/logs/LogsView.vue")
require(view, "Cadeia íntegra", "audit integrity state missing from UI")
require(view, "Integridade da trilha comprometida", "audit integrity alert missing from UI")
require(view, "Identificador do alvo", "semantic target missing from UI details")

if errors:
    for error in errors:
        print(f"FAIL: {error}")
    raise SystemExit(1)

print("PASS: semantic audit actions, secret boundaries, correlation, outcomes and SHA-256 chain are present")

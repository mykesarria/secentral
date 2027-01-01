#!/usr/bin/env python3
"""Cumulative SECENTRAL stability checks.

The filename is retained for compatibility with existing automation. Historical
phase snapshots remain reference material only; active validation checks semantic
invariants of the current cumulative product so accepted fixes do not look like
regressions merely because a whole-file hash changed.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONTRACT_PATH = ROOT / "docs/reference/contracts/phases1-6-stable-behavior.json"

failures: list[str] = []


def fail(message: str) -> None:
    failures.append(message)


def read(rel: str) -> str:
    path = ROOT / rel
    if not path.is_file():
        fail(f"missing required file: {rel}")
        return ""
    return path.read_text(encoding="utf-8")


def require_text(text: str, marker: str, label: str) -> None:
    if marker not in text:
        fail(f"{label}: missing {marker!r}")


def forbid_text(text: str, marker: str, label: str) -> None:
    if marker in text:
        fail(f"{label}: obsolete marker still active: {marker!r}")


if not CONTRACT_PATH.is_file():
    print(f"FAIL: missing closure contract: {CONTRACT_PATH.relative_to(ROOT)}", file=sys.stderr)
    raise SystemExit(1)
contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))

# 1. Connections must preserve the current interaction and scroll contract.
# Whole-file CSS hashes are deliberately not used here: accepted responsive/scroll
# fixes must be allowed while the behavioral invariants remain enforced.
connections_css = read("webui/src/features/connections/connections.css")
connections_view = read("webui/src/features/connections/ConnectionsView.vue")
require_text(
    connections_view,
    contract["current_connections_filter_marker"],
    "Connections primary filter action",
)
page_scroll_blocks = re.findall(r"#page-connections\s*\{([^}]*)\}", connections_css, re.S)
if not any("overflow-y: auto;" in block for block in page_scroll_blocks):
    fail("Connections page no longer owns vertical scrolling")
table_scroll_blocks = re.findall(
    r"#page-connections\s+\.conn-table-scroll\s*\{([^}]*)\}",
    connections_css,
    re.S,
)
if not any(
    "overflow: auto;" in block
    and "overscroll-behavior-x: contain;" in block
    and "overscroll-behavior-y: auto;" in block
    for block in table_scroll_blocks
):
    fail("Connections table scroll chaining contract is missing")

# 2. Every stable pre-Config API remains available unless replaced by the
# canonical service controller introduced later.
manager_go = "\n".join(
    p.read_text(encoding="utf-8")
    for p in sorted((ROOT / "cmd/manager").rglob("*.go"))
)
route_re = re.compile(r'["\']((?:GET|POST|PUT|PATCH|DELETE) /api/[^"\']+)["\']')
current_routes = set(route_re.findall(manager_go))
for route in contract["stable_api_routes_retained"]:
    if route not in current_routes:
        fail(f"stable pre-Config API route disappeared: {route}")

service_route = "POST /api/system/services/{id}/{action}"
if service_route not in current_routes:
    fail(f"canonical managed-service route missing: {service_route}")

frontend_source = "\n".join(
    p.read_text(encoding="utf-8")
    for p in sorted((ROOT / "webui/src").rglob("*"))
    if p.is_file() and p.suffix in {".ts", ".vue"}
)
for legacy, replacement in contract["canonical_service_replacements"].items():
    path = legacy.split(" ", 1)[1]
    if path in manager_go or path in frontend_source:
        fail(f"deprecated direct service endpoint still active: {path}")
    expected_call = f"controlManagedService('{replacement['service']}', '{replacement['action']}')"
    if expected_call not in frontend_source:
        fail(f"canonical replacement for {legacy} is not wired: {expected_call}")

for legacy, replacement in contract.get("stable_frontend_api_replacements", {}).items():
    if replacement not in frontend_source:
        fail(f"stable frontend capability replacement missing: {legacy} -> {replacement}")

# The legacy /api/config backend remains for compatibility even though the native
# Config screen now uses the richer canonical Settings API.
if "GET /api/config" not in current_routes or "POST /api/config" not in current_routes:
    fail("legacy /api/config compatibility routes were removed")

# 3. Stable pages that existed before the Config consolidation remain native and lazy.
registry = read("webui/src/app/pageRegistry.ts")
for page in contract["stable_pre_config_pages"]:
    require_text(registry, f"'{page}'", f"stable page {page}")
if "defineAsyncComponent" not in registry or "lazyPage(() => import(" not in registry:
    fail("native page registry lost lazy loading")

# Public feature helpers exported by the stable pre-Config frontend are a
# compact behavioral surface. Later phases may add helpers or move shell-only
# lifecycle code, but must not silently remove these feature exports.
export_re = re.compile(r"\bexport\s+(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(")
reexport_re = re.compile(r"\bexport\s*\{([^}]+)\}\s*from\s*['\"]")
for feature, expected_names in contract.get("stable_feature_exported_functions", {}).items():
    feature_dir = ROOT / "webui/src/features" / feature
    if not feature_dir.is_dir():
        fail(f"stable feature directory disappeared: {feature}")
        continue
    current_names: set[str] = set()
    for source in feature_dir.rglob("*.ts"):
        source_text = source.read_text(encoding="utf-8")
        current_names.update(export_re.findall(source_text))
        for match in reexport_re.findall(source_text):
            for item in match.split(","):
                exported = item.strip().split(" as ")[-1].strip()
                if re.fullmatch(r"[A-Za-z_$][\w$]*", exported):
                    current_names.add(exported)
    missing = sorted(set(expected_names) - current_names)
    if missing:
        fail(f"stable {feature} exported frontend helpers disappeared: {', '.join(missing)}")

# Dashboard shell lifecycle moved out of the old all-pages shell; require the
# lifecycle pieces that preserve metrics/clock/stream behavior.
shell_runtime = read("webui/src/app/useShellRuntime.ts")
for marker in contract["shell_runtime_markers"]:
    require_text(shell_runtime, marker, "dashboard shell runtime")

# 4. Firewall policy ownership: only semantic structural rules are immutable.
handlers = read("internal/api/handlers.go")
immutable_match = re.search(
    r"func isImmutableFirewallRule\(rule \*FirewallRule\) bool \{(.*?)\n\}",
    handlers,
    re.S,
)
if not immutable_match:
    fail("isImmutableFirewallRule helper missing")
else:
    body = immutable_match.group(1)
    require_text(body, 'rule.SystemMatch == "loopback"', "loopback structural immutability")
    require_text(body, 'rule.SystemMatch == "established_related"', "established/related structural immutability")
    forbid_text(body, 'return rule.SystemMatch != ""', "firewall structural immutability")
    if "def-ssh" in body or "def-web" in body or 'management_interface' in body:
        fail("management convenience rules became immutable again")

store_firewall = read("internal/store/firewall.go")
require_text(store_firewall, 'GetConfig("firewall_seeded"', "one-time firewall seed")
require_text(store_firewall, 'ID: "def-ssh"', "seeded SSH convenience rule")
require_text(store_firewall, 'ID: "def-web"', "seeded web convenience rule")
for semantic in contract["structural_firewall_matches"]:
    require_text(store_firewall, f'SystemMatch: "{semantic}"', "structural firewall seed")

# 5. All phase-integrity guards must be part of the active cumulative gate.
makefile = read("Makefile")
for checker in contract["phase_integrity_checkers"]:
    if not (ROOT / checker).is_file():
        fail(f"phase integrity checker missing: {checker}")
    require_text(makefile, f"python3 {checker}", "make check-contracts")
require_text(makefile, "python3 scripts/check-phases1-6-closure.py", "active cumulative closure gate")

scope_target = re.search(r"^check-fix-scope:\n((?:\t.*\n)+)", makefile, re.M)
if not scope_target:
    fail("Makefile check-fix-scope target missing")
else:
    scope_body = scope_target.group(1)
    require_text(scope_body, "check-phases1-6-closure.py", "current fix-scope target")
    if "phase1" in scope_body.lower() or "r12.5" in scope_body.lower():
        fail("current fix-scope target still depends on a historical phase snapshot")

for target in ("test-frontend-behavior", "test-frontend-behavior-optional"):
    match = re.search(rf"^{re.escape(target)}:([^\n]*)", makefile, re.M)
    if not match or "check-fix-scope" not in match.group(1):
        fail(f"{target} is not gated by the current cumulative closure check")

verify = read("scripts/verify.sh")
forbid_text(verify, "check-r12.5-fix-scope.py", "verify frontend behavior")
require_text(verify, "check-phases1-6-closure.py", "verify frontend behavior")
if verify.count("make check-contracts") < 2:
    fail("verify.sh must run cumulative contracts both before and after the frontend build")

# 6. A clean frontend build must preserve the current Connections primary action style.
theme_check = read("webui/tools/design/check-theme-system.mjs")
require_text(
    theme_check,
    contract["current_connections_filter_marker"],
    "theme checker current Connections marker",
)

# 7. Embedded output must be an actual self-consistent SPA, not just valid source.
index_html = read("cmd/manager/web/app/index.html")
if not re.search(r'/app/assets/index(?:-[^"\']+)?\.js', index_html):
    fail("embedded SPA index does not reference an entry JavaScript asset")
if not (ROOT / "webui/tools/build/check-embedded-js-syntax.mjs").is_file():
    fail("embedded ES-module syntax gate missing")

if failures:
    print("Phases 1-6 technical closure verification failed:", file=sys.stderr)
    for item in failures:
        print(f"- {item}", file=sys.stderr)
    raise SystemExit(1)

print(
    "Phases 1-6 technical closure verified: stable pre-Config APIs/pages preserved, "
    "Connections interaction/scroll contract intact, canonical service replacements present, "
    "Firewall ownership semantics intact, and cumulative validation gates active"
)

#!/usr/bin/env python3
"""Historical reference only; not an active validation gate.

Originally this kept the Connections restoration bounded to the supplied phase-1
package. It is retained to explain/reproduce that milestone, while current
automation uses the cumulative semantic checker.
"""
from pathlib import Path
import hashlib
import sys

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "docs/reference/contracts/connections-phase1-supplied-tree.sha256"
ALLOWED_CHANGED = {
    "Makefile",
    "cmd/manager/web/app/assets/ConnectionsView-r12.3-1ac7a0b904c8.js",
    "internal/api/connection_identity.go",
    "internal/api/connection_identity_test.go",
    "internal/api/connections.go",
    "internal/api/connections_test.go",
    "internal/netlink/process.go",
    "internal/store/connections.go",
    "internal/store/sqlite_connections_test.go",
    "scripts/check-connections-integrity.py",
    "scripts/check-preserved-contracts.py",
    "webui/src/features/connections/ConnectionsView.vue",
    "webui/src/features/connections/useConnections.ts",
    "webui/tools/behavior/check-connections-identity.mjs",
}
ALLOWED_ADDED = {
    "docs/reference/contracts/connections-phase1-approved.json",
    "docs/reference/contracts/connections-phase1-supplied-tree.sha256",
    "scripts/check-connections-phase1-scope.py",
    "docs/reports/connections-restoration-phase1-2026-08-07.md",
}

expected_files: dict[str, str] = {}
for raw in MANIFEST.read_text().splitlines():
    if not raw.strip():
        continue
    digest, relative = raw.split("  ", 1)
    expected_files[relative] = digest

errors: list[str] = []
changed = 0
preserved = 0
for relative, expected in expected_files.items():
    path = ROOT / relative
    if not path.is_file():
        errors.append(f"missing supplied file: {relative}")
        continue
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual == expected:
        preserved += 1
        continue
    if relative not in ALLOWED_CHANGED:
        errors.append(f"unexpected change outside Connections phase 1: {relative}")
    else:
        changed += 1

for path in ROOT.rglob("*"):
    if not path.is_file():
        continue
    relative = path.relative_to(ROOT).as_posix()
    if "__pycache__" in relative or relative.endswith(".pyc"):
        continue
    if relative in expected_files or relative in ALLOWED_ADDED:
        continue
    # Existing packaging outputs are not source changes and are ignored.
    if relative.startswith("dist/") or relative == "coverage.out":
        continue
    errors.append(f"unexpected added file outside Connections phase 1: {relative}")

view = (ROOT / "webui/src/features/connections/ConnectionsView.vue").read_text()
store = (ROOT / "internal/store/connections.go").read_text()
backend = (ROOT / "internal/api/connections.go").read_text()
if "<th>Destino remoto</th>" not in view or "<th>Identidade / serviço</th>" not in view:
    errors.append("Connections BASE table headers are missing")
if "remoteEndpoint(connection) || '—'" not in view:
    errors.append("remote endpoint is no longer IP/port-only")
if "connectionStoredDomainSQL" not in store:
    errors.append("source-aware historical domain projection is missing")
if "ptrLookupConcurrency = 16" not in backend:
    errors.append("PTR concurrency guard is missing")

if errors:
    for error in errors:
        print(f"FAIL: {error}", file=sys.stderr)
    raise SystemExit(1)

print(
    f"Connections phase-1 scope preserved: {preserved} supplied files unchanged; "
    f"{changed} intended supplied files changed"
)

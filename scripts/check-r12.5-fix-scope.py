#!/usr/bin/env python3
"""Historical reference only; not an active validation gate.

R12.4 intentionally preserved the R12.3 production baseline. R12.5 changed only
two production source files; generated frontend assets were allowed to change
because a clean Vite build had to reflect those source corrections. The snapshot
is retained for milestone reproduction, not current cumulative validation.
"""
from pathlib import Path
import hashlib
import sys

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "docs/reference/contracts/r12.3-production-files.sha256"
ALLOWED_EXACT = {
    "internal/api/connections.go",
    "webui/src/features/settings/useSettings.ts",
}
ALLOWED_PREFIXES = ("cmd/manager/web/app/",)

errors: list[str] = []
checked = 0
allowed = 0
for raw in MANIFEST.read_text().splitlines():
    if not raw.strip():
        continue
    expected, relative = raw.split("  ", 1)
    if relative in ALLOWED_EXACT or relative.startswith(ALLOWED_PREFIXES):
        allowed += 1
        continue
    path = ROOT / relative
    if not path.is_file():
        errors.append(f"missing preserved production file: {relative}")
        continue
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    checked += 1
    if actual != expected:
        errors.append(
            f"unexpected production change: {relative} expected={expected} actual={actual}"
        )

connections = (ROOT / "internal/api/connections.go").read_text()
settings = (ROOT / "webui/src/features/settings/useSettings.ts").read_text()
if "domain, identity := splitStoredConnectionName" not in connections:
    errors.append("R12.5 Go build correction is missing")
if "entry.Domain = domain" not in connections:
    errors.append("R12.5 history domain assignment is missing")
if "async function saveGeneralConfig() {\n    if (saving.value) return" not in settings:
    errors.append("R12.5 Config concurrency guard is missing")

if errors:
    for error in errors:
        print(f"FAIL: {error}", file=sys.stderr)
    raise SystemExit(1)

print(
    f"R12.5 fix scope preserved: {checked} baseline production files unchanged; "
    f"{allowed} intended source/generated paths exempted"
)

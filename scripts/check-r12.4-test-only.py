#!/usr/bin/env python3
"""Historical reference only: reproduces the R12.4 test-only boundary. Not an active validation gate."""
from pathlib import Path
import hashlib
import sys

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / 'docs/reference/contracts/r12.3-production-files.sha256'

errors = []
checked = 0
for raw in MANIFEST.read_text().splitlines():
    if not raw.strip():
        continue
    expected, relative = raw.split('  ', 1)
    path = ROOT / relative
    if not path.is_file():
        errors.append(f'missing production file: {relative}')
        continue
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    checked += 1
    if actual != expected:
        errors.append(f'production file changed: {relative} expected={expected} actual={actual}')

if errors:
    for error in errors:
        print(f'FAIL: {error}', file=sys.stderr)
    raise SystemExit(1)
print(f'R12.4 test-only boundary preserved: {checked} R12.3 production files unchanged')

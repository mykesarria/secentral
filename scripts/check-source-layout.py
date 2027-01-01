#!/usr/bin/env python3
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
errors: list[str] = []


def fail(message: str) -> None:
    errors.append(message)


# Build evidence and transient QA reports belong under docs/reports, not root.
for pattern in ("BUILD-VALIDATION*.txt", "*.log", "*.png", "*.jpg", "*.jpeg"):
    for path in ROOT.glob(pattern):
        fail(f"root artifact must be moved to docs/reports or test-results: {path.name}")
if (ROOT / "design-qa.md").exists():
    fail("design-qa.md must remain under docs/reports/build-validation")

# The superseded mock user screen is kept outside the active TypeScript tree.
if (ROOT / "webui/src/features/users").exists():
    fail("obsolete features/users returned to the active frontend tree")
archive = ROOT / "docs/archive/frontend/users-mockup"
# The reproducible source package intentionally excludes docs/archive; archived
# references are delivered by make package-evidence. Validate the archive when
# it is present in a development checkout, but do not make the executable source
# package depend on evidence-only files.
if archive.exists():
    for required in (archive / "README.md", archive / "SOURCE-FILES.sha256"):
        if not required.exists():
            fail(f"archived users reference is incomplete: {required.relative_to(ROOT)}")

# Low-risk R12 file split guardrails. These are intentionally generous and do
# not impose arbitrary limits on unrelated domains.
limits = {
    "cmd/netdaemon": 1000,
    "internal/api/settings": 600,
    "internal/store": 800,
}
# dispatcher.go already exceeded the generic split target in the supplied
# 0.1.0-dev baseline. Grandfather that exact ceiling without allowing it to grow;
# every other Net-Daemon source keeps the 1000-line guard.
netdaemon_baseline_ceilings = {"dispatcher.go": 1016}
for path in sorted((ROOT / "cmd/netdaemon").glob("*.go")):
    if path.name.endswith("_test.go"):
        continue
    lines = len(path.read_text(encoding="utf-8").splitlines())
    ceiling = netdaemon_baseline_ceilings.get(path.name, limits["cmd/netdaemon"])
    if lines > ceiling:
        fail(f"Net-Daemon file exceeds {ceiling} lines: {path.relative_to(ROOT)} ({lines})")
for path in sorted((ROOT / "internal/api").glob("settings*.go")):
    if path.name.endswith("_test.go"):
        continue
    lines = len(path.read_text(encoding="utf-8").splitlines())
    if lines > limits["internal/api/settings"]:
        fail(f"Settings API file exceeds {limits['internal/api/settings']} lines: {path.relative_to(ROOT)} ({lines})")
for path in sorted((ROOT / "internal/store").glob("*.go")):
    if path.name.endswith("_test.go"):
        continue
    lines = len(path.read_text(encoding="utf-8").splitlines())
    if lines > limits["internal/store"]:
        fail(f"store file exceeds {limits['internal/store']} lines: {path.relative_to(ROOT)} ({lines})")

# Generated documentation and architecture entrypoints are required.
required_docs = [
    "docs/architecture/overview.md",
    "docs/architecture/frontend.md",
    "docs/architecture/manager-netdaemon.md",
    "docs/architecture/service-control.md",
    "docs/architecture/database.md",
    "docs/development/build-and-release.md",
    "docs/development/maintenance-guide.md",
    "docs/generated/http-routes.md",
    "docs/generated/ipc-actions.md",
    "docs/generated/frontend-pages.md",
    "docs/reference/contracts/r11-preservation.json",
]
for relative in required_docs:
    if not (ROOT / relative).is_file():
        fail(f"required architecture/consolidation document is missing: {relative}")

# The active frontend and its tooling must not import historical archive paths.
for base in (ROOT / "webui/src", ROOT / "webui/tools"):
    for path in base.rglob("*"):
        if not path.is_file() or path.suffix not in {".ts", ".vue", ".js", ".mjs", ".json"}:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if re.search(r"features/users|docs/archive/frontend/users", text):
            fail(f"active frontend references archived users code: {path.relative_to(ROOT)}")

if errors:
    for message in errors:
        print(f"FAIL: {message}")
    raise SystemExit(1)
print("PASS: source layout, archive and documentation boundaries")

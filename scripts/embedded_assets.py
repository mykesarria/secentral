#!/usr/bin/env python3
"""Helpers for resolving the current Vite assets embedded by the Manager."""

from __future__ import annotations

import re
from pathlib import Path


ENTRYPOINT_RE = re.compile(
    r'<script\b[^>]*\btype=["\']module["\'][^>]*\bsrc=["\']'
    r'(?P<src>/app/assets/[^"\']+\.js)(?:\?[^"\']*)?["\'][^>]*>',
    re.IGNORECASE,
)


def embedded_entrypoint(root: Path) -> Path:
    """Return the single module entrypoint referenced by the embedded index."""

    index_path = root / "cmd/manager/web/app/index.html"
    index_html = index_path.read_text(encoding="utf-8")
    sources = ENTRYPOINT_RE.findall(index_html)
    if len(sources) != 1:
        raise AssertionError(
            f"expected one embedded module entrypoint in {index_path}, found {len(sources)}"
        )

    entrypoint = root / "cmd/manager/web/app" / sources[0].removeprefix("/app/")
    if not entrypoint.is_file():
        raise AssertionError(f"embedded module entrypoint does not exist: {entrypoint}")
    return entrypoint


def unique_embedded_asset(root: Path, pattern: str) -> Path:
    """Return exactly one embedded asset matching a stable Vite chunk prefix."""

    assets = root / "cmd/manager/web/app/assets"
    matches = sorted(path for path in assets.glob(pattern) if path.is_file())
    # Older contract checks refer to Vite's hashed `<Name>-*.js/css` output,
    # while the current build intentionally emits deterministic `<Name>.js/css`
    # chunk names. Accept the deterministic equivalent without weakening the
    # exactly-one-asset invariant.
    if not matches and "-*." in pattern:
        deterministic = pattern.replace("-*.", ".")
        matches = sorted(path for path in assets.glob(deterministic) if path.is_file())
    if len(matches) != 1:
        raise AssertionError(
            f"expected one embedded asset matching {pattern!r}, found {len(matches)}"
        )
    return matches[0]

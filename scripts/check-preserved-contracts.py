#!/usr/bin/env python3
"""Historical reference only: compares against the R11 preservation snapshot. Not an active validation gate."""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT = ROOT / "docs/reference/contracts/r11-preservation.json"
APPROVED_CHANGES = ROOT / "docs/reference/contracts/phase6-approved.json"
APPROVED_OVERLAYS = (
    ROOT / "docs/reference/contracts/host-vm-followup-approved.json",
    ROOT / "docs/reference/contracts/management-port-1699-approved.json",
    ROOT / "docs/reference/contracts/phase8-runtime-followup-approved.json",
    ROOT / "docs/reference/contracts/fluent-design-0.3-approved.json",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_hashes(root: Path, patterns: tuple[str, ...], exclude: tuple[str, ...] = ()) -> dict[str, str]:
    result: dict[str, str] = {}
    for pattern in patterns:
        for path in root.glob(pattern):
            if not path.is_file():
                continue
            rel = path.relative_to(root).as_posix()
            if any(rel.startswith(prefix) for prefix in exclude):
                continue
            result[rel] = sha256_bytes(path.read_bytes())
    return dict(sorted(result.items()))


def manager_routes(root: Path) -> list[dict[str, str]]:
    route_re = re.compile(r'mux\.Handle(?:Func)?\("(GET|POST|PUT|PATCH|DELETE|OPTIONS)\s+([^" ]+)"')
    routes: list[dict[str, str]] = []
    for source_path in sorted((root / "cmd/manager").rglob("*.go")):
        source = source_path.read_text(encoding="utf-8")
        for match in route_re.finditer(source):
            method, path = match.groups()
            tail = source[match.end() : match.end() + 320]
            role_match = re.search(r"RequireRole\(auth\.Role(Admin|Operator|ReadOnly)", tail)
            if role_match:
                role = role_match.group(1).lower()
            elif path.startswith("/api/") and not path.startswith("/api/auth/"):
                role = "authenticated"
            else:
                role = "public"
            routes.append({"method": method, "path": path, "role": role})
    return sorted(routes, key=lambda item: (item["path"], item["method"], item["role"]))


def ipc_actions(root: Path) -> dict[str, list[str]]:
    client_source = "\n".join(
        path.read_text(encoding="utf-8")
        for path in sorted((root / "internal/ipc").rglob("*.go"))
    )
    client = set(re.findall(r'(?:Send|sendOK)\([^\n]*?"([a-z0-9_]+)"', client_source))
    client.update(re.findall(r'(?:Send|sendOK)\(\s*ctx\s*,\s*"([a-z0-9_]+)"', client_source, re.S))

    daemon_source = "\n".join(
        path.read_text(encoding="utf-8")
        for path in sorted((root / "cmd/netdaemon").glob("*.go"))
    )
    start = daemon_source.find("func (d *Dispatcher) Handle")
    if start < 0:
        raise RuntimeError("Net-Daemon Dispatcher.Handle not found")
    end = daemon_source.find("\nfunc ", start + 20)
    dispatch = daemon_source[start : end if end > start else None]
    server: set[str] = set()
    for group in re.findall(r"case\s+([^:]+):", dispatch):
        server.update(re.findall(r'"([a-z0-9_]+)"', group))
    return {"client": sorted(client), "server": sorted(server)}


def sql_fingerprint(root: Path) -> dict[str, object]:
    statements: list[str] = []
    raw_string = re.compile(r"`([^`]*)`", re.S)
    sql_keyword = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|CREATE\s+TABLE|CREATE\s+INDEX|ALTER\s+TABLE|PRAGMA|VACUUM|ANALYZE)\b", re.I)
    for path in sorted(root.rglob("*.go")):
        if any(part in {"vendor", ".git"} for part in path.parts):
            continue
        text = path.read_text(encoding="utf-8")
        for match in raw_string.finditer(text):
            value = match.group(1)
            if sql_keyword.search(value):
                statements.append(re.sub(r"\s+", " ", value).strip())
    statements.sort()
    payload = "\n---\n".join(statements).encode()
    return {"count": len(statements), "sha256": sha256_bytes(payload)}


def strip_comments_and_strings_for_braces(text: str) -> str:
    # Preserve newlines and delimiters while blanking comments/string content.
    out = list(text)
    i = 0
    state = "code"
    while i < len(out):
        c = out[i]
        n = out[i + 1] if i + 1 < len(out) else ""
        if state == "code":
            if c == '/' and n == '/':
                out[i] = out[i + 1] = ' '
                i += 2
                state = "line_comment"
                continue
            if c == '/' and n == '*':
                out[i] = out[i + 1] = ' '
                i += 2
                state = "block_comment"
                continue
            if c == '"':
                out[i] = ' '
                i += 1
                state = "string"
                continue
            if c == "'":
                out[i] = ' '
                i += 1
                state = "rune"
                continue
            if c == '`':
                out[i] = ' '
                i += 1
                state = "raw"
                continue
            i += 1
        elif state == "line_comment":
            if c == '\n':
                state = "code"
            else:
                out[i] = ' '
            i += 1
        elif state == "block_comment":
            if c == '*' and n == '/':
                out[i] = out[i + 1] = ' '
                i += 2
                state = "code"
            else:
                if c != '\n':
                    out[i] = ' '
                i += 1
        elif state in {"string", "rune"}:
            if c == '\\':
                out[i] = ' '
                if i + 1 < len(out):
                    if out[i + 1] != '\n':
                        out[i + 1] = ' '
                    i += 2
                else:
                    i += 1
            else:
                end = '"' if state == "string" else "'"
                if c == end:
                    out[i] = ' '
                    state = "code"
                elif c != '\n':
                    out[i] = ' '
                i += 1
        elif state == "raw":
            if c == '`':
                out[i] = ' '
                state = "code"
            elif c != '\n':
                out[i] = ' '
            i += 1
    return ''.join(out)


def top_level_declarations(text: str) -> list[str]:
    clean = strip_comments_and_strings_for_braces(text)
    line_offsets = [0]
    for match in re.finditer(r"\n", clean):
        line_offsets.append(match.end())

    starts: list[int] = []
    depth_brace = depth_paren = depth_bracket = 0
    for line_start in line_offsets:
        line_end = clean.find('\n', line_start)
        if line_end < 0:
            line_end = len(clean)
        line = clean[line_start:line_end]
        if depth_brace == depth_paren == depth_bracket == 0 and re.match(r"(?:func|type|var|const)\b", line):
            starts.append(line_start)
        for ch in line + '\n':
            if ch == '{': depth_brace += 1
            elif ch == '}': depth_brace -= 1
            elif ch == '(': depth_paren += 1
            elif ch == ')': depth_paren -= 1
            elif ch == '[': depth_bracket += 1
            elif ch == ']': depth_bracket -= 1

    declarations: list[str] = []
    for index, start in enumerate(starts):
        end = starts[index + 1] if index + 1 < len(starts) else len(text)
        chunk = text[start:end]
        # Trim section comments and whitespace between declarations, then ignore
        # formatting-only differences caused by moving declarations to files.
        chunk = re.sub(r"(?m)^\s*//.*$", "", chunk)
        normalized = re.sub(r"\s+", " ", chunk).strip()
        if normalized:
            declarations.append(sha256_bytes(normalized.encode()))
    return declarations


def declaration_snapshot(root: Path) -> dict[str, list[str]]:
    sources = {
        "cmd/netdaemon": [root / "cmd/netdaemon/main.go"],
        "internal/api/settings": [root / "internal/api/settings.go"],
        "internal/store/sqlite": [root / "internal/store/sqlite.go"],
    }
    result: dict[str, list[str]] = {}
    for key, paths in sources.items():
        hashes: list[str] = []
        for path in paths:
            hashes.extend(top_level_declarations(path.read_text(encoding="utf-8")))
        result[key] = hashes
    return result


def current_declarations(root: Path, key: str) -> list[str]:
    if key == "cmd/netdaemon":
        paths = sorted((root / "cmd/netdaemon").glob("*.go"))
    elif key == "internal/api/settings":
        paths = sorted((root / "internal/api").glob("settings*.go"))
    elif key == "internal/store/sqlite":
        paths = sorted((root / "internal/store").glob("*.go"))
    else:
        raise KeyError(key)
    hashes: list[str] = []
    for path in paths:
        if path.name.endswith("_test.go"):
            continue
        hashes.extend(top_level_declarations(path.read_text(encoding="utf-8")))
    return hashes


def build_snapshot(root: Path) -> dict[str, object]:
    return {
        "source": "SECENTRAL R11",
        "http_routes": manager_routes(root),
        "ipc_actions": ipc_actions(root),
        "sql": sql_fingerprint(root),
        "frontend_active": file_hashes(
            root,
            ("webui/src/**/*.ts", "webui/src/**/*.vue", "webui/src/**/*.css", "webui/src/**/*.json"),
            exclude=("webui/src/features/users/",),
        ),
        "model_and_ipc": file_hashes(root, ("internal/model/**/*.go", "internal/ipc/**/*.go")),
        "declarations": declaration_snapshot(root),
    }


def compare_mapping(label: str, expected: dict[str, str], actual: dict[str, str], errors: list[str]) -> None:
    missing = sorted(set(expected) - set(actual))
    added = sorted(set(actual) - set(expected))
    changed = sorted(path for path in set(expected) & set(actual) if expected[path] != actual[path])
    if missing:
        errors.append(f"{label}: missing files: {', '.join(missing)}")
    if added:
        errors.append(f"{label}: unexpected files: {', '.join(added)}")
    if changed:
        errors.append(f"{label}: changed files: {', '.join(changed)}")


def load_approved_changes() -> dict[str, object]:
    approved: dict[str, object] = {}
    sources = (APPROVED_CHANGES, *APPROVED_OVERLAYS)
    for source in sources:
        if not source.exists():
            continue
        layer = json.loads(source.read_text(encoding="utf-8"))
        for key, value in layer.items():
            if key == "declaration_replacements":
                merged = approved.setdefault(key, {})
                for declaration_key, replacements in value.items():
                    merged.setdefault(declaration_key, []).extend(replacements)
            elif key in {"frontend_files", "model_ipc_files"}:
                approved.setdefault(key, {}).update(value)
            else:
                # Scalar inventories (SQL/routes) are intentionally replaced by
                # the newest explicit approval layer. Metadata is informational.
                approved[key] = value
    return approved


def check(snapshot: dict[str, object], root: Path) -> list[str]:
    errors: list[str] = []
    approved = load_approved_changes()

    expected_routes = approved.get("http_routes", snapshot["http_routes"])
    if expected_routes != manager_routes(root):
        errors.append("HTTP route/method/RBAC inventory differs from the approved preservation contract")
    if snapshot["ipc_actions"] != ipc_actions(root):
        errors.append("IPC action inventory differs from R11")

    expected_sql = approved.get("sql", snapshot["sql"])
    if expected_sql != sql_fingerprint(root):
        errors.append("SQL statement fingerprint differs from the approved preservation contract")

    expected_frontend = dict(snapshot["frontend_active"])
    for path, digest in approved.get("frontend_files", {}).items():
        if path not in expected_frontend:
            errors.append(f"approved frontend change is not part of the R11 active frontend: {path}")
            continue
        expected_frontend[path] = digest

    compare_mapping(
        "active frontend",
        expected_frontend,
        file_hashes(
            root,
            ("webui/src/**/*.ts", "webui/src/**/*.vue", "webui/src/**/*.css", "webui/src/**/*.json"),
            exclude=("webui/src/features/users/",),
        ),
        errors,
    )
    expected_model_ipc = dict(snapshot["model_and_ipc"])
    for path, digest in approved.get("model_ipc_files", {}).items():
        if path not in expected_model_ipc:
            errors.append(f"approved model/IPC change is not part of the R11 contract: {path}")
            continue
        expected_model_ipc[path] = digest
    compare_mapping(
        "model/IPC files",
        expected_model_ipc,
        file_hashes(root, ("internal/model/**/*.go", "internal/ipc/**/*.go")),
        errors,
    )

    approved_replacements = approved.get("declaration_replacements", {})
    for key, expected_hashes in snapshot["declarations"].items():
        expected = collections.Counter(expected_hashes)
        for replacement in approved_replacements.get(key, []):
            old_digest = replacement["old"]
            new_digest = replacement["new"]
            if expected[old_digest] <= 0:
                errors.append(f"{key}: approved declaration replacement references an unknown R11 digest")
                continue
            expected[old_digest] -= 1
            if expected[old_digest] == 0:
                del expected[old_digest]
            expected[new_digest] += 1

        actual = collections.Counter(current_declarations(root, key))
        absent = expected - actual
        duplicated = {
            digest: actual[digest] - expected[digest]
            for digest in expected
            if actual[digest] > expected[digest]
        }
        if absent:
            errors.append(f"{key}: {sum(absent.values())} R11 declarations were changed or lost")
        if duplicated:
            errors.append(f"{key}: {sum(duplicated.values())} R11 declarations were duplicated during the split")
    return errors


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", type=Path, help="write snapshot using this source root")
    args = parser.parse_args()

    if args.write:
        SNAPSHOT.parent.mkdir(parents=True, exist_ok=True)
        SNAPSHOT.write_text(json.dumps(build_snapshot(args.write.resolve()), indent=2, ensure_ascii=False) + "\n")
        print(f"WROTE: {SNAPSHOT}")
        return

    snapshot = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    errors = check(snapshot, ROOT)
    if errors:
        for error in errors:
            print(f"FAIL: {error}")
        raise SystemExit(1)
    print("PASS: API, IPC, SQL, active frontend and moved Go declarations match the approved preservation contract")


if __name__ == "__main__":
    main()

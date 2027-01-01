#!/usr/bin/env python3
from __future__ import annotations

import argparse
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs/generated"


def source_line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def normalize_path(path: str) -> list[str]:
    path = path.split("?", 1)[0]
    path = re.sub(r"\$\{[^}]+\}|\{[^}]+\}", "{x}", path)
    return (path.rstrip("/") or "/").split("/")


def paths_match(left: str, right: str) -> bool:
    a, b = normalize_path(left), normalize_path(right)
    return len(a) == len(b) and all(x == y or x == "{x}" or y == "{x}" for x, y in zip(a, b))


def collect_routes() -> list[dict[str, object]]:
    route_re = re.compile(r'mux\.Handle(?:Func)?\("(GET|POST|PUT|PATCH|DELETE|OPTIONS)\s+([^" ]+)"')
    result: list[dict[str, object]] = []
    source_paths = list((ROOT / "cmd/manager").rglob("*.go")) + [ROOT / "internal/api/websocket.go"]
    for path in sorted(set(source_paths)):
        text = path.read_text(encoding="utf-8")
        matches = list(route_re.finditer(text))
        for index, match in enumerate(matches):
            method, route = match.groups()
            # Limit RBAC inference to this route registration. A fixed-size tail
            # can see RequireRole from the next mux.Handle and mislabel
            # authenticated read-only endpoints as admin/operator.
            next_start = matches[index + 1].start() if index + 1 < len(matches) else len(text)
            route_block = text[match.start() : next_start]
            role_match = re.search(r"RequireRole\(auth\.Role(Admin|Operator|ReadOnly)", route_block)
            if role_match:
                role = role_match.group(1).lower()
            elif "authSvc.Middleware" in route_block:
                role = "authenticated"
            elif route.startswith("/api/") and not route.startswith("/api/auth/"):
                role = "authenticated"
            else:
                role = "public"
            result.append({
                "method": method,
                "path": route,
                "role": role,
                "source": path.relative_to(ROOT).as_posix(),
                "line": source_line(text, match.start()),
                "consumers": [],
            })

    calls: list[dict[str, str]] = []
    candidates = list((ROOT / "webui/src").rglob("*.api.ts")) + [
        ROOT / "webui/src/app/useShellRuntime.ts",
        ROOT / "webui/src/shared/auth/sessionActivity.ts",
    ]
    for path in sorted(set(candidates)):
        text = path.read_text(encoding="utf-8")
        for match in re.finditer(r"apiFetch\(\s*([`'\"])(/api/.*?)(?:\1)", text, re.S):
            request_path = match.group(2).split("\n", 1)[0]
            tail = text[match.end() : match.end() + 180].split("apiFetch(", 1)[0]
            method_match = re.search(r"method:\s*['\"](GET|POST|PUT|PATCH|DELETE)['\"]", tail)
            calls.append({
                "method": method_match.group(1) if method_match else "GET",
                "path": request_path,
                "source": path.relative_to(ROOT).as_posix(),
            })
        for match in re.finditer(r"EventSource\(\s*['\"](/api/[^'\"]+)", text):
            calls.append({"method": "GET", "path": match.group(1), "source": path.relative_to(ROOT).as_posix()})

    for route in result:
        route["consumers"] = sorted({
            call["source"] for call in calls
            if call["method"] == route["method"] and paths_match(call["path"], route["path"])
        })
    return sorted(result, key=lambda item: (str(item["path"]), str(item["method"])))


def collect_ipc() -> list[dict[str, object]]:
    clients: dict[str, set[str]] = {}
    pattern = re.compile(r'(?:Send|sendOK)\([^\n]*?"([a-z0-9_]+)"')
    multiline = re.compile(r'(?:Send|sendOK)\(\s*ctx\s*,\s*"([a-z0-9_]+)"', re.S)
    for path in sorted((ROOT / "internal/ipc").rglob("*.go")):
        text = path.read_text(encoding="utf-8")
        for regex in (pattern, multiline):
            for match in regex.finditer(text):
                clients.setdefault(match.group(1), set()).add(f"{path.relative_to(ROOT).as_posix()}:{source_line(text, match.start())}")

    daemon_files = sorted((ROOT / "cmd/netdaemon").glob("*.go"))
    server_locations: dict[str, str] = {}
    for path in daemon_files:
        text = path.read_text(encoding="utf-8")
        start = text.find("func (d *Dispatcher) Handle")
        if start < 0:
            continue
        end = text.find("\nfunc ", start + 20)
        block = text[start : end if end > start else None]
        for match in re.finditer(r"case\s+([^:]+):", block):
            for action in re.findall(r'"([a-z0-9_]+)"', match.group(1)):
                server_locations[action] = f"{path.relative_to(ROOT).as_posix()}:{source_line(text, start + match.start())}"

    actions = sorted(set(clients) | set(server_locations))
    return [
        {
            "action": action,
            "clients": sorted(clients.get(action, set())),
            "server": server_locations.get(action, "—"),
            "status": "ok" if action in clients and action in server_locations else "orphan",
        }
        for action in actions
    ]


def collect_pages() -> list[dict[str, str]]:
    path = ROOT / "webui/src/app/pageRegistry.ts"
    text = path.read_text(encoding="utf-8")
    block_match = re.search(r"export const pages:.*?= \{(.*)\n\}\n", text, re.S)
    if not block_match:
        raise RuntimeError("page registry not found")
    block = block_match.group(1)
    pages: list[dict[str, str]] = []
    entry_re = re.compile(
        r"^\s{2}([a-z0-9]+):\s*\{(.*?)^\s{2}\},",
        re.M | re.S,
    )
    for match in entry_re.finditer(block):
        key, value = match.groups()
        def field(name: str) -> str:
            found = re.search(rf"\b{name}:\s*'([^']+)'", value)
            return found.group(1) if found else "—"
        import_match = re.search(r"import\('([^']+)'\)", value)
        pages.append({
            "id": key,
            "title": field("title"),
            "label": field("label"),
            "icon": field("icon"),
            "component": import_match.group(1) if import_match else "—",
        })
    return pages


def render_routes() -> str:
    rows = collect_routes()
    lines = [
        "# Inventário HTTP gerado\n",
        "Gerado por `scripts/generate-architecture-inventory.py`. Não editar manualmente.\n",
        f"Total: **{len(rows)} rotas**, sendo **{sum(str(r['path']).startswith('/api/') for r in rows)} APIs**.\n",
        "| Método | Rota | RBAC | Fonte | Consumidores frontend |",
        "|---|---|---|---|---|",
    ]
    for row in rows:
        consumers = "<br>".join(f"`{item}`" for item in row["consumers"]) or "—"
        lines.append(
            f"| `{row['method']}` | `{row['path']}` | {row['role']} | "
            f"`{row['source']}:{row['line']}` | {consumers} |"
        )
    return "\n".join(lines) + "\n"


def render_ipc() -> str:
    rows = collect_ipc()
    lines = [
        "# Inventário IPC gerado\n",
        "Gerado por `scripts/generate-architecture-inventory.py`. Não editar manualmente.\n",
        f"Total: **{len(rows)} ações**.\n",
        "| Ação | Clientes Manager | Dispatcher Net-Daemon | Estado |",
        "|---|---|---|---|",
    ]
    for row in rows:
        clients = "<br>".join(f"`{item}`" for item in row["clients"]) or "—"
        server = f"`{row['server']}`" if row["server"] != "—" else "—"
        lines.append(f"| `{row['action']}` | {clients} | {server} | {row['status']} |")
    return "\n".join(lines) + "\n"


def render_pages() -> str:
    rows = collect_pages()
    lines = [
        "# Inventário de páginas Vue gerado\n",
        "Gerado por `scripts/generate-architecture-inventory.py`. Não editar manualmente.\n",
        f"Total: **{len(rows)} páginas assíncronas registradas**.\n",
        "| ID | Título | Rótulo | Ícone | Componente |",
        "|---|---|---|---|---|",
    ]
    for row in rows:
        lines.append(
            f"| `{row['id']}` | {row['title']} | {row['label']} | `{row['icon']}` | `{row['component']}` |"
        )
    lines.extend([
        "",
        "## Código arquivado",
        "",
        "A antiga tela demonstrativa de usuários está em `docs/archive/frontend/users-mockup` e não participa do build.",
    ])
    return "\n".join(lines) + "\n"


def outputs() -> dict[Path, str]:
    return {
        OUT / "http-routes.md": render_routes(),
        OUT / "ipc-actions.md": render_ipc(),
        OUT / "frontend-pages.md": render_pages(),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    expected = outputs()
    if args.check:
        stale = []
        for path, content in expected.items():
            if not path.exists() or path.read_text(encoding="utf-8") != content:
                stale.append(path.relative_to(ROOT).as_posix())
        if stale:
            raise SystemExit("FAIL: generated architecture inventory is stale: " + ", ".join(stale))
        print("PASS: generated architecture inventory is current")
        return
    OUT.mkdir(parents=True, exist_ok=True)
    for path, content in expected.items():
        path.write_text(content, encoding="utf-8")
        print(f"WROTE: {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()

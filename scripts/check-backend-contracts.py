#!/usr/bin/env python3
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def read_go_package(path: str) -> str:
    package_dir = ROOT / path
    return "\n".join(
        source.read_text(encoding="utf-8")
        for source in sorted(package_dir.glob("*.go"))
        if not source.name.endswith("_test.go")
    )


def fail(message: str) -> None:
    raise SystemExit(f"FAIL: {message}")


# Manager HTTP routes and frontend calls.
manager_sources = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "cmd/manager").rglob("*.go"))
manager_sources += "\n" + read("internal/api/websocket.go")
route_re = re.compile(r'mux\.Handle(?:Func)?\("(GET|POST|PUT|PATCH|DELETE|OPTIONS)\s+([^" ]+)"')
routes: list[dict[str, str]] = []
route_matches = list(route_re.finditer(manager_sources))
for index, match in enumerate(route_matches):
    method, path = match.groups()
    # Inspect only the current mux.Handle expression. Looking a fixed number of
    # bytes ahead can accidentally borrow RequireRole from the next route and
    # report an authenticated GET as admin/operator.
    next_start = route_matches[index + 1].start() if index + 1 < len(route_matches) else len(manager_sources)
    route_block = manager_sources[match.start() : next_start]
    role_match = re.search(r"RequireRole\(auth\.Role(Admin|Operator|ReadOnly)", route_block)
    if role_match:
        role = role_match.group(1).lower()
    elif path.startswith("/api/") and not path.startswith("/api/auth/"):
        role = "authenticated"
    else:
        role = "public"
    routes.append({"method": method, "path": path, "role": role})

frontend_calls: list[dict[str, str]] = []
frontend_files = list((ROOT / "webui/src").rglob("*.api.ts")) + [ROOT / "webui/src/app/useShellRuntime.ts"]
for path in frontend_files:
    source = path.read_text(encoding="utf-8")
    for match in re.finditer(r"apiFetch\(\s*([`'\"])(/api/.*?)(?:\1)", source, re.S):
        request_path = match.group(2).split("\n", 1)[0]
        request_path = re.sub(r"\$\{[^}]+\}", "{param}", request_path)
        tail = source[match.end() : match.end() + 180].split("apiFetch(", 1)[0]
        method_match = re.search(r"method:\s*['\"](GET|POST|PUT|PATCH|DELETE)['\"]", tail)
        frontend_calls.append({"method": method_match.group(1) if method_match else "GET", "path": request_path})
    for match in re.finditer(r"EventSource\(\s*['\"](/api/[^'\"]+)", source):
        frontend_calls.append({"method": "GET", "path": match.group(1)})


def normalize(path: str) -> list[str]:
    path = path.split("?", 1)[0]
    path = re.sub(r"\{param\}|\{[^}]+\}", "{x}", path)
    return (path.rstrip("/") or "/").split("/")


def path_matches(frontend: str, backend: str) -> bool:
    front_parts, back_parts = normalize(frontend), normalize(backend)
    return len(front_parts) == len(back_parts) and all(
        left == right or left == "{x}" or right == "{x}"
        for left, right in zip(front_parts, back_parts)
    )

unmatched = [
    call for call in frontend_calls
    if not any(call["method"] == route["method"] and path_matches(call["path"], route["path"]) for route in routes)
]
if unmatched:
    fail("frontend calls without matching backend routes: " + ", ".join(f"{x['method']} {x['path']}" for x in unmatched))

rbac_issues: list[str] = []
for route in routes:
    if not route["path"].startswith("/api/"):
        continue
    auth_route = route["path"].startswith("/api/auth/")
    if not auth_route and route["role"] == "public":
        rbac_issues.append(f"protected route is public: {route['method']} {route['path']}")
    if route["method"] != "GET" and not auth_route and route["role"] == "authenticated":
        if route["path"] != "/api/settings/session/password":
            rbac_issues.append(f"mutation lacks explicit operator/admin role: {route['method']} {route['path']}")

settings_routes = [route for route in routes if route["path"].startswith("/api/settings/")]
for route in settings_routes:
    mutating = route["method"] != "GET"
    if route["path"].endswith("/session/password"):
        if route["role"] != "authenticated":
            rbac_issues.append(f"own password change must be authenticated: {route}")
    elif "/diagnostic/" in route["path"] or route["path"] == "/api/settings/connectivity":
        if route["role"] != "operator":
            rbac_issues.append(f"diagnostic route must require operator: {route}")
    elif mutating and route["role"] != "admin":
        rbac_issues.append(f"Settings mutation must require admin: {route}")
if rbac_issues:
    fail("; ".join(rbac_issues))

# Manager IPC client and Net-Daemon dispatcher contract.
ipc_client = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "internal/ipc").rglob("*.go"))
netdaemon = read_go_package("cmd/netdaemon")
client_actions = set(re.findall(r'(?:Send|sendOK)\([^\n]*?"([a-z0-9_]+)"', ipc_client))
client_actions.update(re.findall(r'(?:Send|sendOK)\(\s*ctx\s*,\s*"([a-z0-9_]+)"', ipc_client, re.S))
start = netdaemon.index("func (d *Dispatcher) Handle")
end = netdaemon.find("\nfunc ", start + 20)
dispatch = netdaemon[start : end if end > start else None]
server_actions: set[str] = set()
for group in re.findall(r"case\s+([^:]+):", dispatch):
    server_actions.update(re.findall(r'"([a-z0-9_]+)"', group))
missing_actions = sorted(client_actions - server_actions)
if missing_actions:
    fail("Manager IPC actions missing from Net-Daemon: " + ", ".join(missing_actions))

print(f"PASS: {len(routes)} backend routes ({sum(r['path'].startswith('/api/') for r in routes)} API)")
print(f"PASS: {len(frontend_calls)} frontend API calls match backend methods and paths")
print(f"PASS: {len(settings_routes)} Settings routes satisfy the RBAC matrix")
print(f"PASS: {len(client_actions)} Manager IPC actions have Net-Daemon dispatcher cases")

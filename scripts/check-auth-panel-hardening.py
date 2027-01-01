#!/usr/bin/env python3
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
errors: list[str] = []

def text(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")

def require(value: str, needle: str, label: str) -> None:
    if needle not in value:
        errors.append(f"missing {label}: {needle}")

def forbid(value: str, needle: str, label: str) -> None:
    if needle in value:
        errors.append(f"forbidden {label}: {needle}")

# The historical dashboard may remain as a non-served migration/parity fixture,
# but no production embed/public tree or Router path may expose it.
for rel in (
    "cmd/manager/web/dashboard.html",
    "cmd/manager/web/app/generated/legacy-dashboard.js",
    "webui/public/generated/legacy-dashboard.js",
):
    if (ROOT / rel).exists():
        errors.append(f"legacy dashboard production artifact exists: {rel}")

manager = text("cmd/manager/main.go")
require(manager, 'if r.URL.Path != "/"', "public static catch-all deny guard")
require(manager, 'http.NotFound(w, r)', "unknown public path rejection")
forbid(manager, 'HandleFunc("GET /dashboard', "legacy dashboard route")
require(manager, '"script-src \'self\'"', "strict script CSP")
require(manager, '"script-src-attr \'none\'"', "inline script attribute CSP")
forbid(manager, '"script-src \'self\' \'unsafe-inline\'"', "unsafe-inline script CSP")
require(manager, 'strings.HasPrefix(r.URL.Path, "/api/")', "API no-store policy")
require(manager, 'mux.Handle("GET /login.css", fileServer)', "explicit login stylesheet route")
require(manager, 'mux.Handle("GET /login-theme.js", fileServer)', "explicit login theme bootstrap route")
require(manager, 'mux.Handle("GET /secentral-logo.png", fileServer)', "explicit public Login logo route")
require(manager, 'mux.HandleFunc("GET /favicon.ico"', "explicit public favicon route")
require(manager, 'fileServer.ServeHTTP(w, r)', "embedded favicon file serving")
forbid(manager, 'const favicon =', "obsolete inline SVG favicon")
require(manager, 'mux.Handle("POST /api/auth/activity"', "authenticated user-activity route")

# Login and the source/embedded SPA shells must not need inline JavaScript.
for rel in ("cmd/manager/web/login.html", "webui/index.html", "cmd/manager/web/app/index.html"):
    markup = text(rel)
    for match in re.finditer(r"<script(?P<attrs>[^>]*)>(?P<body>[\s\S]*?)</script>", markup, re.I):
        attrs, body = match.group("attrs"), match.group("body").strip()
        if "src=" not in attrs.lower() and body:
            errors.append(f"inline JavaScript remains in {rel}")
            break

sync = text("webui/tools/legacy/sync.mjs")
require(sync, "rm(path.join(runtimeDirectory, 'legacy-dashboard.js'), { force: true })", "build-time legacy runtime removal")
require(sync, "rm(path.join(embeddedWebDirectory, 'dashboard.html'), { force: true })", "build-time legacy HTML removal")
forbid(sync, "writeFile(path.join(runtimeDirectory, 'legacy-dashboard.js')", "legacy runtime regeneration")
forbid(sync, "path.join(embeddedWebDirectory, 'dashboard.html'),\n    dashboard.source", "legacy HTML regeneration")

# Refresh sessions are single-use server-side state. Only a hash of the JTI is persisted.
jwt = text("internal/auth/jwt.go")
store_users = text("internal/store/users.go")
schema = text("internal/store/sqlite.go")
handlers = text("internal/api/handlers.go")
require(jwt, 'TokenType   string `json:"typ"`', "typed JWT claim")
require(jwt, "randomTokenID()", "cryptographically random JWT ID")
require(schema, "CREATE TABLE IF NOT EXISTS auth_refresh_sessions", "refresh-session table")
require(store_users, "sha256.Sum256", "hashed refresh-session identifier")
require(store_users, "RotateRefreshSession", "single-use refresh rotation")
require(store_users, "TouchRefreshSession", "server-side activity heartbeat")
require(schema, "last_activity TEXT NOT NULL", "persisted refresh-session activity")
require(handlers, "refresh_reuse_detected", "refresh replay detection")
require(handlers, "RevokeUserSessions(user.ID, user.AuthVersion)", "refresh replay family revocation")
require(handlers, "session_idle_timeout", "explicit idle-session expiry response")

# Only human interaction may extend the inactivity window. Ordinary API polling
# is deliberately absent from this controller.
session_activity = text("webui/src/shared/auth/sessionActivity.ts")
for event_name in ("pointerdown", "keydown", "wheel", "hashchange", "focus"):
    require(session_activity, f"'{event_name}'", f"{event_name} activity signal")
forbid(session_activity, "pointermove", "passive pointer movement activity")
require(session_activity, "fetch('/api/auth/activity'", "activity heartbeat request")
require(session_activity, "REFRESH_LOCK_NAME", "cross-tab refresh serialization")
require(text("webui/src/shared/api/http.ts"), "refreshActiveSession", "401 refresh-and-retry path")

login_markup = text("cmd/manager/web/login.html")
login_script = text("cmd/manager/web/login.js")
require(login_markup, 'href="/login.css"', "external Fluent login stylesheet")
require(login_markup, 'src="/login-theme.js"', "pre-paint login theme bootstrap")
require(login_markup, 'autocomplete="current-password"', "password-manager-compatible login field")
require(login_markup, 'aria-live="assertive"', "accessible authentication errors")
require(login_markup, 'class="login-access"', "left-side Login surface")
require(login_markup, 'class="login-visual"', "clean Login visual surface")
require(login_markup, 'class="login-orb"', "Login blue circle")
require(login_markup, 'src="/secentral-logo.png"', "SECENTRAL Login emblem")
require(login_markup, 'href="/favicon.ico" type="image/x-icon"', "multi-resolution Login favicon")
require(login_markup, 'meta name="secentral-version" content="__SECENTRAL_VERSION__"', "dynamic Login version metadata")
require(login_markup, 'Console administrativo local · SECENTRAL', "minimal Login footer")
require(manager, 'html.EscapeString(version)', "escaped Login version injection")
require(manager, '"__SECENTRAL_VERSION__"', "Login version placeholder replacement")
require(login_script, 'meta[name="secentral-version"]', "Login version metadata reader")
require(login_script, 'Console administrativo local · SECENTRAL ${version}', "dynamic Login footer version")
if login_markup.find('class="login-access"') > login_markup.find('class="login-visual"'):
    errors.append("Login surface must precede the visual surface")
for removed_copy in (
    "PLANO DE CONTROLE LOCAL",
    "Segurança e rede em um só ponto.",
    "Sessão protegida",
    "15 min sem atividade",
    "Operação auditável",
    "Ambiente administrativo restrito",
):
    forbid(login_markup, removed_copy, "removed Login development copy")

login_styles = text("cmd/manager/web/login.css")
require(login_styles, "grid-template-columns: minmax(390px, 44%) minmax(440px, 56%);", "left-first Login layout")
require(login_styles, "border-radius: 7px;", "Fluent Login button radius")
require(login_styles, ".login-button:focus-visible", "keyboard-visible Login button focus")
require(login_styles, "border: 1px solid var(--panel-stroke);", "raised Login panel border")
require(login_styles, "right: clamp(-420px, -28vw, -280px);", "bottom-right Login circle placement")

for rel in (
    "cmd/manager/web/secentral-logo.png",
    "webui/src/assets/secentral-logo.png",
):
    payload = (ROOT / rel).read_bytes()
    if len(payload) < 26 or payload[:8] != b"\x89PNG\r\n\x1a\n" or payload[25] != 6:
        errors.append(f"logo asset is not a true RGBA PNG: {rel}")

favicon_payload = (ROOT / "cmd/manager/web/favicon.ico").read_bytes()
if favicon_payload[:4] != b"\x00\x00\x01\x00":
    errors.append("favicon is not a real ICO container")

# Browser regression coverage is part of the Login contract. The local server
# must remain isolated from privileged Gateway services.
playwright = text("tests/e2e/login.spec.ts")
playwright_server = text("tests/e2e/login-server.cjs")
root_package = text("package.json")
require(root_package, '"test:e2e:login": "playwright test tests/e2e/login.spec.ts"', "scoped Playwright Login command")
require(playwright, "atividade humana renova a janela", "active-operator browser test")
require(playwright, "polling de fundo não impede logout", "idle-expiry browser test")
require(playwright, "page.clock.fastForward(15 * 60 * 1000 + 5_000)", "deterministic inactivity clock")
require(playwright, "script:not([src])", "inline-script browser assertion")
require(playwright_server, "endpoint intentionally unavailable in isolated browser test", "isolated API fallback")
forbid(playwright_server, "node:child_process", "subprocess support in browser fixture")
forbid(playwright_server, "child_process", "subprocess support in browser fixture")
forbid(playwright_server, "sudo ", "privileged command in browser fixture")
forbid(playwright_server, "systemctl", "system service mutation in browser fixture")

# Brute force resistance needs independent source and account buckets.
require(handlers, '"ip:" + clientIP', "per-IP login throttle")
require(handlers, '"account:" + in.Username', "per-account login throttle")
require(handlers, "recordThrottleFailures", "multi-bucket failure accounting")
proxy = text("internal/requestmeta/requestmeta.go")
require(proxy, "for i := len(forwarded) - 1; i >= 0; i--", "right-to-left trusted proxy chain resolution")
require(proxy, "trustedProxyIP(ip)", "trusted proxy boundary filtering")

# bcrypt input/cost and UI/server validation must agree.
password = text("internal/auth/password.go")
validation = text("internal/validate/schema.go")
settings = text("internal/api/settings_helpers.go")
require(password, "PasswordHashCost = 12", "bcrypt cost 12")
require(password, "BCryptMaxPasswordBytes = 72", "bcrypt 72-byte boundary")
require(validation, "len([]byte(in.Password)) > 72", "login bcrypt length guard")
require(settings, "auth.BCryptMaxPasswordBytes", "settings bcrypt length guard")

# The default control plane is bound by firewall policy to the selected management interface.
firewall_store = text("internal/store/firewall.go")
firewall_kernel = text("internal/netlink/firewall.go")
installer = text("installer/install.sh")
require(firewall_store, 'SystemMatch: "management_interface"', "seeded management-interface rule")
require(firewall_kernel, 'case "management_interface", "management_egress", "wan_interface", "lan_interface", "lan_ingress":', "nftables management-interface compiler")
require(installer, 'MANAGEMENT_IFACES=("$LAN_IFACE")', "gateway LAN-only management interface set")
require(installer, 'MANAGEMENT_IFACES=("$WAN_IFACE" "$LAN_IFACE")', "gateway WAN+LAN management interface set")
require(installer, 'for iface in "${MANAGEMENT_IFACES[@]}"; do', "bootstrap Manager interface iteration")
require(installer, r'iifname \"${iface}\" tcp dport ${MANAGER_PORT} counter accept', "bootstrap Manager selected-interface restriction")

recovery = text("cmd/netdaemon/recovery_firewall.go")
require(recovery, 'case "management_wan_lan":', "runtime recovery WAN+LAN policy")
require(recovery, 'case "management_interface", "":', "runtime recovery LAN-only policy")
require(recovery, 'os.Rename(tmpName, path)', "atomic recovery nftables replacement")
require(text("cmd/netdaemon/dispatcher.go"), 'persistRecoveryFirewall(d.cfg.RecoveryNftablesPath, d.cfg, appliedRules)', "recovery policy synchronization after firewall apply")
require(text("configs/systemd/secentral-netdaemon.service"), '/var/lib/secentral-privileged', "Net-Daemon recovery nftables write boundary")
forbid(text("configs/systemd/secentral-netdaemon.service"), '/etc/nftables.conf', "runtime write access to nftables loader")

if errors:
    for error in errors:
        print(f"FAIL: {error}")
    sys.exit(1)
print("PASS: authentication, session, CSP, legacy-dashboard and management-plane hardening invariants hold")

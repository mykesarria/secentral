#!/usr/bin/env python3
from __future__ import annotations

import re
import sys
from pathlib import Path

from embedded_assets import embedded_entrypoint, unique_embedded_asset

ROOT = Path(__file__).resolve().parents[1]


def text(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def go_package(path: str, pattern: str = "*.go") -> str:
    return "\n".join(
        source.read_text(encoding="utf-8")
        for source in sorted((ROOT / path).glob(pattern))
        if not source.name.endswith("_test.go")
    )


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


manager = text("cmd/manager/main.go")
settings_go = go_package("internal/api", "settings*.go")
backup_go = text("internal/api/settings_backup.go")
netdaemon = go_package("cmd/netdaemon")
network_go = text("internal/api/network.go")
suricata_go = text("internal/api/ids.go")
dns_go = text("internal/api/handlers.go")
updates_go = text("cmd/manager/api_updates.go")
ipc_client = text("internal/ipc/client.go")
settings_api = text("webui/src/features/settings/settings.api.ts")
managed_services_api = text("webui/src/shared/api/managedServices.ts")
dns_api = text("webui/src/features/dns/dns.api.ts")
ids_api = text("webui/src/features/ids-ips/idsIps.api.ts")
settings_state = text("webui/src/features/settings/useSettings.ts")
settings_types = text("webui/src/features/settings/types.ts")
installer = text("installer/install.sh")
manager_unit = text("configs/systemd/secentral-manager.service")
netdaemon_unit = text("configs/systemd/secentral-netdaemon.service")
dhcp_unit = text("configs/systemd/secentral-dhcp.service")
makefile = text("Makefile")

routes = {
    "GET /api/settings/general": None,
    "PUT /api/settings/general": "auth.RoleAdmin",
    "GET /api/settings/system": None,
    "GET /api/system/services": None,
    "POST /api/system/services/{id}/{action}": "auth.RoleAdmin",
    "GET /api/settings/users": "auth.RoleAdmin",
    "POST /api/settings/users": "auth.RoleAdmin",
    "PUT /api/settings/users/{id}": "auth.RoleAdmin",
    "PATCH /api/settings/users/{id}/status": "auth.RoleAdmin",
    "POST /api/settings/users/{id}/password": "auth.RoleAdmin",
    "DELETE /api/settings/users/{id}": "auth.RoleAdmin",
    "GET /api/settings/session": None,
    "POST /api/settings/session/password": None,
    "GET /api/settings/kernel": None,
    "GET /api/settings/components": None,
    "POST /api/settings/diagnostic/{tool}": "auth.RoleOperator",
    "POST /api/settings/maintenance/{action}": "auth.RoleAdmin",
    "POST /api/settings/connectivity": "auth.RoleOperator",
    "GET /api/settings/backup": "auth.RoleAdmin",
    "POST /api/settings/backup/export": "auth.RoleAdmin",
    "POST /api/settings/backup/import": "auth.RoleAdmin",
}
for route, role in routes.items():
    marker = f'mux.Handle("{route}"'
    start = manager.find(marker)
    require(start >= 0, f"missing route: {route}")
    block = manager[start : start + 280]
    require("authSvc.Middleware" in block, f"route is not authenticated: {route}")
    if role:
        require(role in block, f"route {route} does not require {role}")

frontend_paths = [
    "/api/settings/general",
    "/api/settings/system",
    "/api/system/services",
    "/api/settings/users",
    "/api/settings/session",
    "/api/settings/kernel",
    "/api/settings/components",
    "/api/settings/diagnostic/",
    "/api/settings/maintenance/",
    "/api/settings/connectivity",
    "/api/settings/backup",
    "/api/settings/backup/export",
    "/api/settings/backup/import",
    "/api/auth/logout",
]
for path in frontend_paths:
    require(path in settings_api, f"frontend Settings API path is missing: {path}")

for forbidden in ("0.1.0-dev", "SECENTRAL v0.1", "status: 'active' // fake"):
    require(forbidden not in settings_state and forbidden not in text("webui/src/features/settings/SettingsView.vue"),
            f"hardcoded Settings runtime value remains: {forbidden}")
require("version: '—'" in settings_state, "Settings version must start unavailable")
require("requiredServiceIDs = ['manager', 'netdaemon', 'nftables']" in settings_state,
        "Settings health is not tied to required runtime services")
require("decorateServices(result.services)" in settings_state,
        "service response envelope is not handled correctly")
require("decorateServices(freshServices)" not in settings_state,
        "service refresh passes the response envelope as a service array")
require("document.getElementById('page-system')?.classList.contains('active')" not in settings_state,
        "async Settings polling still depends on a legacy active class")
require("mustChangePassword: boolean" in settings_types,
        "session type does not model the mandatory password-change state")

# Manager may run read-only inspection commands only. Mutating operating-system
# commands belong exclusively to the Net-Daemon.
for forbidden in ("systemctl", "apt-get", "conntrack", "unbound-control", "hostnamectl", "timedatectl"):
    require(not re.search(rf'exec\.Command(?:Context)?\([^\n]*["\']{re.escape(forbidden)}["\']', manager + settings_go + backup_go),
            f"Manager executes privileged command directly: {forbidden}")
for allowed in ('exec.CommandContext(r.Context(), "uname", "-r")', 'exec.CommandContext(ctx, "sysctl", "-n", key)'):
    require(allowed in settings_go, f"expected read-only system inspection changed: {allowed}")

require("decodePayload(req.Payload" in netdaemon, "strict privileged IPC decoder is not used")
require(re.search(r"\b\w+\.DisallowUnknownFields\(\)", netdaemon) is not None,
        "privileged IPC decoder does not reject unknown fields")
require("operationSem" in settings_go and "beginExclusiveOperation" in settings_go,
        "destructive Settings operations are not serialized")
require("beginServiceOperation" in settings_go and "serviceOps" in settings_go,
        "managed service operations are not serialized independently per service")
require("LocalResolverRequired" in settings_go and "dhcpLocalResolverRequired" in network_go,
        "Unbound stop does not protect DHCP clients that depend on the local resolver")
require("SetSpecializedServiceControllers(dnsHandler, suricataHandler, networkHandler)" in manager,
        "managed services are not wired to the dedicated Unbound, Suricata and DHCP controllers")
require('mux.Handle("POST /api/system/services/{id}/{action}"' in manager,
        "canonical managed-service route is missing")
for legacy_route in (
    "/api/settings/services/{id}/restart",
    "/api/settings/services/{id}/toggle",
    "/api/dns/start",
    "/api/dns/stop",
    "/api/ids/start",
    "/api/ids/stop",
):
    require(legacy_route not in manager, f"legacy parallel service route remains: {legacy_route}")
require("/api/system/services/${encodeURIComponent(id)}/${encodeURIComponent(action)}" in managed_services_api,
        "frontend shared service client does not use the canonical route")
require("controlManagedService('unbound', 'start')" in dns_api and
        "controlManagedService('unbound', 'stop')" in dns_api,
        "DNS page bypasses the canonical managed-service route")
require("controlManagedService('suricata', 'start')" in ids_api and
        "controlManagedService('suricata', 'stop')" in ids_api,
        "IDS/IPS page bypasses the canonical managed-service route")
require("apiSetServiceState(serviceId, action)" in settings_state,
        "Settings service buttons do not send explicit start/stop actions")
require(settings_go.count("h.controlManagedService") >= 2,
        "managed-service action or restart-all bypasses the canonical service coordinator")
require("func (h *SuricataHandler) ControlService" in suricata_go and
        "h.daemon.StartSuricata" in suricata_go and "h.daemon.StopSuricata" in suricata_go,
        "Suricata Settings actions do not reuse the IDS/IPS managed flow")
require("func (h *NetworkHandler) ControlDHCP" in network_go and
        "h.applyAndPersistDHCP" in network_go,
        "DHCP Settings actions do not reuse persisted Network desired state")
require("func (h *DNSHandler) ControlService" in dns_go and
        "h.daemon.StartUnbound" in dns_go and "h.daemon.StopUnbound" in dns_go,
        "Unbound Settings actions do not reuse the DNS managed flow")
require('service == "unbound" || service == "suricata" || service == "secentral-dhcp"' in netdaemon,
        "generic Net-Daemon service control can still bypass Unbound, Suricata or DHCP validation")
require('persist service boot enablement' in netdaemon and
        'd.sysd.EnableService(ctx, service)' in netdaemon,
        "generic SECENTRAL Services start/restart does not persist boot enablement")
require('persist service boot disablement' in netdaemon and
        'd.sysd.DisableService(ctx, service)' in netdaemon,
        "generic SECENTRAL Services stop does not persist boot disablement")
require('case "restart_core_services"' in netdaemon and "RestartCoreServices" in ipc_client,
        "restart-all does not separate dependent-service reconciliation from core restart")
require("restart-all must be coordinated by the Manager" in netdaemon,
        "legacy restart-all still restarts optional services directly through systemd")
require("APT index refresh failed; falling back to existing indexes" in netdaemon and
        "DPkg::Lock::Timeout=30" in netdaemon and "APT::Update::Error-Mode=any" in netdaemon,
        "APT update checking lacks bounded locking, strict refresh or stale-index fallback")
require("publicSystemUpdatesError" in updates_go,
        "update failures are still hidden behind an unhelpful generic 503 response")
require(settings_go.count('"net.ipv4.ip_forward"') == 1,
        "kernel status contains duplicate IPv4 forwarding rows")
require("validatePrimaryInterfaceAssignments" in settings_go,
        "ambiguous Host/WAN/LAN primary assignments are not rejected")
require("auth_version=COALESCE(auth_version,1)+1" in backup_go,
        "backup restore does not revoke restored token families")
require("PRAGMA quick_check" in backup_go and "ExpectedSHA256" in backup_go,
        "backup restore integrity checks are incomplete")
require("async function saveGeneralConfig() {\n    if (saving.value) return" in settings_state,
        "Config general save can still issue concurrent PUT requests")

# Phase 5: Config must orchestrate canonical subsystem controllers instead of
# building parallel Network/Firewall state.
require("SetFirewallController(firewallHandler)" in manager and
        "h.firewall.ReapplyPersistedPolicy(ctx)" in settings_go,
        "Settings maintenance does not delegate firewall reconciliation to the canonical controller")
require("h.daemon.ApplyRules(ctx" not in text("internal/api/settings_maintenance.go"),
        "Settings maintenance still applies a partial firewall payload directly")
require("func (h *FirewallHandler) ReapplyPersistedPolicy" in text("internal/api/handlers.go"),
        "Firewall canonical manual-reconcile entrypoint is missing")
require("ReconcilePersistedGeneralSettings" in manager and
        manager.find('retryBootApply("general Settings"') < manager.find('// Sync firewall rules'),
        "persisted general Settings are not reconciled before firewall/NAT boot policy")
require("loadPersistedGeneralSettings" in settings_go and
        "settings.Hostname = strings.TrimSpace(hostname)" in settings_go and
        "settings.Timezone = currentTimezone()" in settings_go,
        "General Settings GET does not distinguish persisted desired state from runtime hostname/timezone truth")
require("ConfiguredHostInterface" in netdaemon and "generalInterfacesSynchronized" in settings_go,
        "Settings cannot compare canonical interface assignments with Net-Daemon runtime configuration")
require("validateUniquePrimaryInterfaceRole" in network_go,
        "Network controller can still create ambiguous Host/WAN/LAN primary roles")
for installer_key in ("SECENTRAL_INITIAL_MODE", "SECENTRAL_INITIAL_HOST_IFACE", "SECENTRAL_INITIAL_WAN_IFACE", "SECENTRAL_INITIAL_LAN_IFACE"):
    require(installer_key in installer, f"installer does not seed canonical Config state: {installer_key}")
require("currentSession = await fetchCurrentSession()" in settings_state and
        "if (currentSession.mustChangePassword)" in settings_state and
        "if (currentSession.role === 'admin')" in settings_state,
        "Settings startup is not session-first/RBAC-aware")
require("editingOwnAccount" in settings_state and "userId: string" in settings_types and
        "use “Alterar minha senha”" in text("webui/src/features/settings/SettingsView.vue"),
        "self-account edits can still misuse the administrator temporary-password flow")
require("auth_version=auth_version + CASE WHEN username<>? OR role<>?" in text("internal/store/users.go"),
        "email-only user profile edits still revoke the current token family")
require("interfaceAssignmentSource" in settings_state and "Configurar interfaces em Rede" in text("webui/src/features/settings/SettingsView.vue"),
        "Config does not surface the canonical Host/WAN/LAN assignment source")
require("Reaplicar política de firewall" in settings_state,
        "Settings still labels canonical firewall reconciliation as a generic nftables reload")
try:
    settings_chunk = unique_embedded_asset(ROOT, "SettingsView-*.js")
    settings_css_chunk = unique_embedded_asset(ROOT, "SettingsView-*.css")
    entry_chunk = embedded_entrypoint(ROOT)
except AssertionError as error:
    raise AssertionError(f"embedded Settings assets are missing or ambiguous: {error}") from error
compiled_settings = settings_chunk.read_text(encoding="utf-8")
compiled_entry = entry_chunk.read_text(encoding="utf-8")
compiled_css = settings_css_chunk.read_text(encoding="utf-8")
compiled_app_js = "\n".join(
    path.read_text(encoding="utf-8")
    for path in (ROOT / "cmd/manager/web/app/assets").glob("*.js")
)
for marker in ("Configurar interfaces em Rede", "networkSynchronized", "Reaplicar política de firewall",
               "Sessão atual indisponível.", "editingOwnAccount"):
    require(marker in compiled_settings, f"embedded Settings bundle is not synchronized: {marker}")
require("cfg-interface-summary" in compiled_css,
        "embedded Settings CSS does not include canonical interface assignment summary")
require(settings_chunk.name in compiled_entry and settings_css_chunk.name in compiled_entry,
        "app entry does not reference the synchronized Settings assets")
settings_api = text("webui/src/features/settings/settings.api.ts")
require("export async function updateUser" in settings_api and
        "return await response.json() as { reauthenticate?: boolean }" in settings_api and
        "/api/settings/users/" in compiled_app_js,
        "Settings update-user API does not consume the reauthentication response")

require('install -d -o root -g "$SECENTRAL_GROUP" -m 0750 "$CONFIG_DIR"' in installer,
        "/etc/secentral is not root-owned and group-readable only")
require('install -d -o root -g root -m 0700 "$PRIVILEGED_DATA_DIR"' in installer,
        "privileged state directory is not root-only")
require('setcap -r "${INSTALL_DIR}/secentral-netdaemon"' in installer,
        "installer does not clear stale file capabilities")
require("SECENTRAL_INITIAL_ADMIN_PASSWORD=" in installer and "One-time administrator bootstrap secret removed" in installer,
        "one-time administrator secret is not scrubbed after bootstrap")
require("SECENTRAL_ALLOW_INSECURE_DEFAULT_ADMIN" not in manager and 'password = "admin"' not in manager,
        "insecure default administrator fallback remains")
require("dev-secret-do-not-use" not in makefile and "secrets.token_hex(32)" in makefile,
        "development Manager target uses a fixed JWT secret")

for directive in (
    "NoNewPrivileges=yes",
    "ProtectSystem=strict",
    "PrivateDevices=yes",
    "ProtectKernelTunables=yes",
    "CapabilityBoundingSet=",
    "AmbientCapabilities=",
    "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
):
    require(directive in manager_unit, f"Manager systemd hardening missing: {directive}")

for directive in (
    "NoNewPrivileges=yes",
    "ProtectSystem=full",
    "LockPersonality=yes",
    "RestrictNamespaces=yes",
    "RemoveIPC=yes",
    "KeyringMode=private",
    "SystemCallArchitectures=native",
    "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
):
    require(directive in netdaemon_unit, f"Net-Daemon systemd hardening missing: {directive}")

for directive in (
    "NoNewPrivileges=yes",
    "ProtectSystem=strict",
    "ProtectKernelModules=yes",
    "ProtectKernelTunables=yes",
    "LockPersonality=yes",
    "RestrictNamespaces=yes",
    "RemoveIPC=yes",
    "KeyringMode=private",
    "SystemCallArchitectures=native",
    "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET",
):
    require(directive in dhcp_unit, f"DHCP systemd hardening missing: {directive}")

print(f"PASS: {len(routes)} Settings/system routes authenticated with expected RBAC")
print(f"PASS: {len(frontend_paths)} frontend Settings API contracts present")
print("PASS: Settings runtime values default to unknown and derive health from real services")
print("PASS: Manager privileged-command boundary and strict Net-Daemon IPC invariants")
print("PASS: Unbound, Suricata and DHCP service actions converge on managed controllers")
print("PASS: restart-all uses specialized dependent-service flows and deferred core restart")
print("PASS: APT checks use bounded IPC, lock timeout, stale fallback and actionable errors")
print("PASS: Config concurrency, interface assignment, backup and kernel-status invariants")
print("PASS: Phase 5 canonical Network/Firewall/general-state, RBAC startup and self-account invariants")
print("PASS: installer permissions, bootstrap secret cleanup and Manager systemd hardening")
print("PASS: Net-Daemon and DHCP systemd isolation invariants")

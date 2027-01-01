#!/usr/bin/env python3
"""WireGuard-first Gate 1 semantic guardrails."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
failures = []


def text(path):
    target = ROOT / path
    if not target.is_file():
        failures.append(f"missing VPN file: {path}")
        return ""
    return target.read_text(encoding="utf-8", errors="replace")


def require(source, marker, label):
    if marker not in source:
        failures.append(f"{label}: missing {marker!r}")


def forbid(source, marker, label):
    if marker in source:
        failures.append(f"{label}: forbidden {marker!r}")


model = text("internal/model/vpn.go")
daemon = text("cmd/netdaemon/vpn.go") + text("cmd/netdaemon/vpn_telemetry.go")
dispatcher = text("cmd/netdaemon/dispatcher.go")
timeouts = text("cmd/netdaemon/main.go")
client = text("internal/ipc/client.go")
api = text("internal/api/vpn.go")
manager = text("cmd/manager/main.go")
systemd = text("internal/systemd/client.go")
unit = text("configs/systemd/secentral-netdaemon.service")
installer = text("installer/install.sh")
registry = text("webui/src/app/pageRegistry.ts")
sidebar = text("webui/src/app/AppSidebar.vue")
view = text("webui/src/features/vpn/VPNView.vue")
hook = text("webui/src/features/vpn/useVPN.ts")
front_api = text("webui/src/features/vpn/vpn.api.ts")
front_types = text("webui/src/features/vpn/types.ts")

for marker in ("WireGuardConfig", "WireGuardPeerRuntime", "VPNOverview", "DefaultRouteGuard", "LatestHandshake", "ReceiveBytes", "TransmitBytes"):
    require(model, marker, "sanitized VPN model")
persistent_model = model.split("// VPNPeerKeyPair", 1)[0]
for marker in ('json:"private_key', 'json:"preshared_key'):
    forbid(persistent_model + front_types, marker, "no persisted secret API fields")
require(model, "VPNPeerKeyPair", "explicit ephemeral client identity boundary")
require(model, 'PrivateKey string `json:"private_key"`', "one-time client private key response")

for marker in (
    'wireGuardInterface  = "secentral-wg0"', 'wireGuardConfigPath = "/etc/wireguard/secentral-wg0.conf"',
    "validateWireGuardConfig", "default routes are blocked", "overlaps", "validateWireGuardConfigFile",
    'writeFileAtomic(wireGuardConfigPath, candidate, 0600)', "# Managed by SECENTRAL.",
    "generateWireGuardPrivateKey", "wireGuardPublicKey", "parseWireGuardDump", "failWireGuardApply",
    "previous state restored", "verifyWireGuardActive", "3*time.Minute",
    "wireGuardFirewallPolicy", "ApplyVPNPolicy", "persistWireGuardFirewallPolicy",
    'policyEnabled := request.Action == "enable" || request.Action == "start" || request.Action == "restart"',
    "if !policyEnabled", 'd.applyVPNFirewallPolicy(policy)',
):
    require(daemon, marker, "privileged WireGuard transaction")
for marker in ("sh -c", "bash -c"):
    forbid(daemon + model, marker, "WireGuard command boundary")

for marker in ('"get_vpn_overview", "apply_vpn_config", "control_vpn", "generate_vpn_peer_identity"', "handleVPNRequest"):
    require(dispatcher, marker, "WireGuard dispatcher")
for marker in ('case "get_vpn_overview"', 'case "apply_vpn_config"', 'case "control_vpn"', 'case "generate_vpn_peer_identity"'):
    require(daemon, marker, "WireGuard action handler")
for marker in ('Send(ctx, "get_vpn_overview"', 'Send(ctx, "apply_vpn_config"', 'Send(ctx, "control_vpn"', 'Send(ctx, "generate_vpn_peer_identity"'):
    require(client, marker, "WireGuard IPC client")
for marker in ('case "apply_vpn_config":', 'case "control_vpn":', '"get_vpn_overview"'):
    require(timeouts, marker, "WireGuard deadlines and read-only audit classification")

for marker in ("NewVPNHandler", "vpn.wireguard.config.v1", "sync.Mutex", "h.mu.Lock()", "ProvisionPeer", "recordVPNAudit", '"failure"', '"success"'):
    require(api, marker, "VPN Manager transaction and audit")
for marker in ("normalizeVPNAccessNetworks", "prefix.Masked().String()", "candidate.Peers[index].AccessNetworks = normalized"):
    require(api, marker, "canonical LAN/VLAN routing boundary")
for marker in ('GET /api/vpn/overview', 'PUT /api/vpn/config', 'POST /api/vpn/peers/provision', 'POST /api/vpn/control/{action}', "auth.RoleAdmin"):
    require(manager, marker, "VPN HTTP/RBAC routes")
require(systemd, '"wg-quick@secentral-wg0": true', "fixed systemd allowlist")
require(unit, "-/etc/wireguard", "Net-Daemon WireGuard write boundary")
for marker in ('retryBootApply("VPN and remote-access policy"', 'daemonClient.ApplyVPNConfig(ctx, vpnConfig)'):
    require(manager, marker, "WireGuard boot firewall reconciliation")

for marker in ("INSTALL_WIREGUARD=true", "--no-wireguard", "PACKAGES+=(wireguard-tools)", "install -d -o root -g root -m 0700 /etc/wireguard", "no tunnel was activated"):
    require(installer, marker, "WireGuard installer")

for marker in ("id: 'vpn'", "import('@/features/vpn/VPNView.vue')"):
    require(registry, marker, "VPN page registration")
require(sidebar, "pages: ['dns', 'idsips', 'vpn']", "VPN sidebar protection order")
require(sidebar, "pages: ['network', 'system', 'tetragon', 'logs']", "VPN-to-Security sidebar order")
for marker in ('id="page-vpn"', 'data-feature-status="wireguard-complete"', "Rotas separadas por cliente", "Pares e handshakes", "Firewall integrado", "Teste simples em três passos", "UiConfirmDialog"):
    require(view, marker, "VPN Fluent UI")
for marker in ("fetchVPNOverview", "saveVPNConfig", "controlVPN", "provisionVPNPeer", "session.role === 'admin'", "setInterval", "Number.isInteger(bits)", "profile?.ipv4 || []"):
    require(hook, marker, "VPN frontend lifecycle/RBAC")
for marker in ("/api/vpn/overview", "/api/vpn/config", "/api/vpn/peers/provision", "/api/vpn/control/"):
    require(front_api, marker, "VPN frontend API")
for marker in ("normalizeVPNOverview", "addresses: stringList(overview.addresses)", "peers: Array.isArray(overview.peers)", "routes: stringList(overview.routes)"):
    require(front_api, marker, "VPN null-safe response normalization")
require(api, "normalizeVPNOverviewCollections", "VPN non-null JSON collections")

if failures:
    print("FAIL: VPN WireGuard Gate 1 contracts")
    for failure in failures:
        print(" -", failure)
    raise SystemExit(1)
print("PASS: VPN WireGuard backend, privilege boundary, rollback, RBAC, audit, installer and Fluent UI")

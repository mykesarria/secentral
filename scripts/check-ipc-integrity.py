#!/usr/bin/env python3
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
errors: list[str] = []

def text(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")

def require(condition: bool, message: str) -> None:
    if not condition:
        errors.append(message)

def forbid(condition: bool, message: str) -> None:
    if condition:
        errors.append(message)

client = text("internal/ipc/client.go")
server = text("cmd/netdaemon/main.go")
protocol = text("cmd/netdaemon/protocol.go")
services = text("cmd/netdaemon/managed_services.go")
systemd = text("internal/systemd/client.go")
manager_unit = text("configs/systemd/secentral-manager.service")
daemon_unit = text("configs/systemd/secentral-netdaemon.service")
updates = text("cmd/netdaemon/updates.go")
diagnostics = text("cmd/netdaemon/diagnostics.go")

# Transport authentication and filesystem permissions.
require("os.Chmod(cfg.SocketPath, 0660)" in server, "Net-Daemon socket is not restricted to 0660")
require("SO_PEERCRED" in server and "GetsockoptUcred" in server, "IPC peer credentials are not verified")
require("peerUID == 0 || peerUID == managerUID" in server, "IPC peer UID allowlist changed")

# One connection = one bounded and unambiguous request/response.
require("maxIPCRequestBytes = 4 << 20" in server, "IPC request size limit is missing")
require("io.ReadAll(io.LimitReader(r, maxIPCRequestBytes+1))" in server, "request framing does not consume one bounded write stream")
require("dec.DisallowUnknownFields()" in server, "Net-Daemon request schema is not strict")
require("request must contain exactly one JSON document" in server, "Net-Daemon does not reject a second request document")
require("maxIPCResponseBytes = 32 << 20" in client, "IPC response size limit is missing")
require("io.ReadAll(io.LimitReader(r, maxIPCResponseBytes+1))" in client, "Manager response parser is not bounded")
require("dec.DisallowUnknownFields()" in client, "Manager response schema is not strict")
require("response must contain exactly one JSON document" in client, "Manager does not reject a second response document")
require("response ID mismatch" in client, "Manager no longer correlates IPC response IDs")
require("CloseWrite()" in client, "Manager does not delimit the one-request stream")

# Deadlines and cancellation must cover the connected socket, not only DialContext.
require("ctxDeadline.Before(deadline)" in client, "caller deadline is not propagated to the connected UDS")
require("case <-ctx.Done():" in client and "conn.SetDeadline(time.Now())" in client,
        "context cancellation cannot interrupt a blocked IPC socket")
require("context.WithTimeout(ctx, operationTimeout)" in server, "Net-Daemon operation timeout is missing")
require("func ipcOperationTimeout(action string) time.Duration" in server,
        "per-action Net-Daemon timeout policy is missing")
# Normal mutation paths must give the daemon less time than the Manager client so
# that the daemon can return its timeout/error before the client abandons the UDS.
for server_marker, client_marker, label in (
    ('case "apply_rules":\n\t\treturn 40 * time.Second', 'WithTimeout(45*time.Second).Send(ctx, "apply_rules"', "firewall apply"),
    ('case "apply_suricata", "start_suricata":\n\t\treturn 130 * time.Second', 'WithTimeout(150*time.Second).sendOK(ctx, "apply_suricata"', "Suricata apply"),
    ('case "update_suricata_rules":\n\t\treturn 9*time.Minute + 30*time.Second', 'WithTimeout(10*time.Minute).Send(ctx, "update_suricata_rules"', "Suricata rules update"),
):
    require(server_marker in server and client_marker in client,
            f"daemon/client timeout margin changed for {label}")

# Privileged payloads remain strict and action audit logs do not serialize payloads.
require("func decodePayload" in protocol and "DisallowUnknownFields" in protocol,
        "privileged payload decoder is not strict")
require('slog.Info("privileged IPC action"' in server, "security-relevant IPC actions are not audit logged")
require('"req_id", req.ID' in server and '"action", req.Action' in server and '"duration_ms"' in server,
        "privileged IPC audit record lacks correlation/action/duration")
forbidden_audit = '"payload", req.Payload'
forbid(forbidden_audit in server, "privileged IPC audit log contains request payloads")

# Service control stays fixed/allowlisted; domain services cannot use the generic controller.
require("allowedServices" in systemd and "validateService(name)" in systemd,
        "systemd service execution is not allowlisted")
require("exec.CommandContext(ctx" in systemd and '"systemctl", action, service+".service"' in systemd,
        "systemd execution path is no longer argument-vector based")
for shell in ('exec.CommandContext(ctx, "sh"', 'exec.CommandContext(ctx, "bash"', 'exec.Command("sh"', 'exec.Command("bash"'):
    forbid(shell in systemd, "systemd client introduced shell command execution")
require('service == "unbound" || service == "suricata" || service == "secentral-dhcp"' in services,
        "generic service controller can bypass specialized domain controllers")
require('service == "nftables"' in services and "persisted firewall policy" in services,
        "generic service controller can bypass canonical nftables reconciliation")

# APT refresh must not weaken the whole root daemon just because Debian APT
# needs to switch to its _apt sandbox user. Execute only the network-facing
# index refresh through a transient PID-1-owned service and keep APT's own
# sandbox enabled.
require("runAPTRefreshCommand(updateCtx" in updates, "APT index refresh still runs directly under Net-Daemon NoNewPrivileges")
for apt_marker in (
    'systemdRunPath    = "/usr/bin/systemd-run"',
    '"--wait"',
    '"--pipe"',
    '"--collect"',
    '"--property=NoNewPrivileges=no"',
    '"--property=ProtectSystem=full"',
    'aptRefreshMaxTime = 130 * time.Second',
    '"--property=RuntimeMaxSec=%ds"',
):
    require(apt_marker in diagnostics, f"APT transient refresh boundary missing: {apt_marker}")
forbid("APT::Sandbox::User=root" in diagnostics or "APT::Sandbox::User=root" in updates,
       "APT _apt sandbox was disabled to work around Net-Daemon hardening")

# Preserve the established privilege split. Do not silently weaken the units while auditing Phase 6.
for marker in ("User=secentral", "NoNewPrivileges=yes", "PrivateDevices=yes", "ProtectSystem=strict", "CapabilityBoundingSet="):
    require(marker in manager_unit, f"Manager systemd hardening missing: {marker}")
for marker in ("User=root", "NoNewPrivileges=yes", "PrivateTmp=yes", "ProtectHome=yes", "ProtectSystem=full"):
    require(marker in daemon_unit, f"Net-Daemon baseline hardening missing: {marker}")

if errors:
    for error in errors:
        print("FAIL:", error)
    sys.exit(1)
print("PASS: IPC peer auth, framing, deadlines, audit logging, service allowlists and systemd privilege split are intact")

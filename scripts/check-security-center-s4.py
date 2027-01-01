#!/usr/bin/env python3
"""Cumulative semantic guardrails for Security Center phase S4 (Lynis)."""
from __future__ import annotations
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
failures: list[str] = []

def text(path: str) -> str:
    p = ROOT / path
    if not p.is_file():
        failures.append(f"missing required S4 file: {path}")
        return ""
    return p.read_text(encoding="utf-8", errors="replace")

def require(src: str, marker: str, label: str) -> None:
    if marker not in src:
        failures.append(f"{label}: missing {marker!r}")

def forbid(src: str, marker: str, label: str) -> None:
    if marker in src:
        failures.append(f"{label}: forbidden {marker!r}")

view = text("webui/src/features/security/SecurityView.vue")
lynis_view = text("webui/src/features/security/LynisView.vue")
require(lynis_view, 'data-feature-status="lynis-complete"', "Lynis canonical completion marker")
lynis_api = text("webui/src/features/security/lynis.api.ts")
lynis_hook = text("webui/src/features/security/useLynis.ts")
overview = text("webui/src/features/security/useSecurityOverview.ts")
navigation = text("webui/src/features/security/useSecurityNavigation.ts")
model = text("internal/model/lynis.go")
api = text("internal/api/lynis.go")
client = text("internal/ipc/client.go")
dispatcher = text("cmd/netdaemon/dispatcher.go")
security_dispatcher = text("cmd/netdaemon/security_dispatcher.go")
executor = text("cmd/netdaemon/lynis.go")
executor_tests = text("cmd/netdaemon/lynis_test.go")
netdaemon_main = text("cmd/netdaemon/main.go")
store = text("internal/store/lynis.go")
store_tests = text("internal/store/lynis_test.go")
schema = text("internal/store/sqlite.go")
manager = text("cmd/manager/main.go")
installer = text("installer/install.sh")
doc = text("docs/features/security.md")
makefile = text("Makefile")

for m in (
    "import LynisView from './LynisView.vue'",
    "securityNav.selectSection('lynis')",
    '<LynisView',
): require(view, m, "SecurityView S4")
for m in (
    "Lynis", "Executar auditoria", "Hardening", "Histórico",
    "Achados da auditoria selecionada", "HOST LOCAL", "Net-Daemon",
    "lynis.timer", "runtime isolado", "relatório bruto",
): require(lynis_view, m, "Lynis UI")
for m in (
    "/api/security/lynis/overview",
    "/api/security/lynis/history",
    "/api/security/lynis/runs/",
    "/api/security/lynis/audit",
): require(lynis_api, m, "Lynis frontend API")
for m in ("fetchLynisOverview", "fetchLynisHistory", "fetchLynisRun", "runLynisAudit", "auditAllowed"):
    require(lynis_hook, m, "Lynis frontend state")
for m in ("fetchLynisOverview", "id: 'lynis'", "Postura local · Hardening", "timer_status"):
    require(overview, m, "Security overview S4")
for m in ("activeSection", "selectSection", "SECURITY_SECTION_EVENT", "#/security"):
    require(navigation, m, "Lynis local subtab navigation")
for marker in ("window.history.pushState", "/security?section="):
    forbid(navigation, marker, "Lynis local subtab routing")

for m in (
    "LynisRuntimeStatus", "TimerStatus", "TimerEnabled", "LynisFinding",
    "LynisScanResult", "LynisScanSummary", "LynisRun", "LynisOverview",
): require(model, m, "Lynis model")
for m in (
    "GetLynisStatus", "RunLynisAudit", "LatestLynisRun", "ListLynisRuns",
    "GetLynisRun", "StartLynisRun", "CompleteLynisRun", "FailLynisRun", "Lynis audit failed",
): require(api, m, "Lynis API handler")
for m in (
    '"get_tetragon_overview", "get_tetragon_events", "run_tetragon_probe"',
    '"get_lynis_status", "run_lynis_audit"',
    "handleLocalSecurityRequest",
): require(dispatcher, m, "local security IPC allowlist")
for m in ('case "get_lynis_status":', 'case "run_lynis_audit":'):
    require(security_dispatcher, m, "Lynis IPC dispatcher")
for m in ("GetLynisStatus", "RunLynisAudit", "8*time.Minute+15*time.Second"):
    require(client, m, "Lynis IPC client")
for m in ('case "run_lynis_audit":', "return 8 * time.Minute", '"get_lynis_status"'):
    require(netdaemon_main, m, "Net-Daemon operation deadlines")

for m in (
    "findSafeLynisBinary", '"/usr/sbin/lynis"', '"/usr/bin/lynis"',
    "info.Mode().Perm()&0o022", "stat.Uid != 0", "os.ModeSymlink",
    "findSafeLynisLayout", "validateLynisRuntimeRoot", "readSafeLynisProfile",
    "lynisManagedProfileOverrides", "refresh-repositories=no", "skip-plugins=yes",
    "skip-upgrade-test=yes", "upload=no", '"--usecwd"', '"--plugindir"',
    '"--profile"', '"--report-file"', '"--log-file"', '"--cronjob"',
    "lynisTimerState", "lynisServiceActive", "io.Discard", "maxLynisReportBytes",
    "recognizedFields", "parseLynisFinding", "len(parts) == 5", "maxLynisFindings",
): require(executor, m, "privileged Lynis executor")
for m in (
    "TestParseLynisFindingPreservesAmbiguousPipePayload",
    "TestParseLynisReportRejectsOversizeFile",
    "TestParseLynisReportRejectsUnrecognizedContent",
    "TestParseLynisReportUsesUnknownHardeningSentinel",
): require(executor_tests, m, "Lynis parser regression tests")

for m in ("lynis_scan_runs", "lynis_findings", "FOREIGN KEY(run_id)", "ON DELETE CASCADE"):
    require(schema, m, "Lynis schema")
for m in ("maxStoredLynisRuns = 100", "StartLynisRun", "CompleteLynisRun", "FailLynisRun", "RecoverInterruptedLynisRuns", "LatestLynisRun", "ListLynisRuns", "GetLynisRun", "DELETE FROM lynis_scan_runs"):
    require(store, m, "Lynis store")
for m in ("TestLynisRunPersistenceAndHistoryBound", "TestLynisRunLifecyclePersistsRunningCompletedAndFindings", "TestLynisFailedAndInterruptedRunsAreDurable"):
    require(store_tests, m, "Lynis lifecycle regression")

for m in (
    "NewLynisHandler", "GET /api/security/lynis/overview",
    "GET /api/security/lynis/history", "GET /api/security/lynis/runs/{id}",
    "POST /api/security/lynis/audit", "auth.RoleOperator",
): require(manager, m, "Lynis route wiring")

for m in (
    "INSTALL_LYNIS=true", "--no-lynis", "PACKAGES+=(lynis)",
    "_lynis_service_runtime_mask_created", "_lynis_timer_runtime_mask_created",
    "cleanup_package_runtime_masks", "systemctl mask lynis.timer",
    "/etc/lynis/default.prf", "/usr/share/lynis/include", "/usr/share/lynis/db",
    "stat -c '%u'", "8#022", "timer masked and service inactive",
): require(installer, m, "secure Lynis installation")
for m in (
    "S4", "Lynis", "lynis-report.dat", "sob demanda", "Host", "Gateway",
    "lynis.timer", "pacote assinado da distribuição via APT", "curl | bash",
): require(doc, m, "S4 documentation")
require(makefile, "python3 scripts/check-security-center-s4.py", "cumulative contract target")

for marker in ("curl -fsSL", "releases/latest/download/install.sh | bash", "git clone https://github.com/CISOfy/lynis"):
    forbid(installer, marker, "Lynis installer supply-chain policy")
for marker in ("systemctl enable lynis", "systemctl start lynis"):
    forbid(installer.lower(), marker.lower(), "Lynis must not auto-start")
for marker in ('"/usr/local/sbin/lynis"', '"/usr/local/bin/lynis"', 'exec.LookPath("lynis")'):
    forbid(executor, marker, "Lynis executor must use distro-controlled paths")
for marker in ("raw_report", "stdout", "stderr"):
    # stdout/stderr wording is allowed in documentation/comments, but not in JSON model fields.
    forbid(model.lower(), marker, "raw Lynis command/report data must not cross IPC")

assets_dir = ROOT / "cmd/manager/web/app/assets"
embedded = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in assets_dir.glob("*.js")) if assets_dir.is_dir() else ""
for m in (
    "/api/security/lynis/overview", "/api/security/lynis/audit",
    "Executar auditoria", "Achados da auditoria", "lynis.timer",
): require(embedded, m, "embedded S4 frontend")

if failures:
    for failure in failures:
        print(f"FAIL: {failure}")
    raise SystemExit(1)
print("PASS: Security Center S4 Lynis execution, isolation, persistence, UI and installer boundaries")

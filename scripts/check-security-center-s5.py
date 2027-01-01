#!/usr/bin/env python3
"""Cumulative semantic guardrails for Security Center phase S5 (chkrootkit)."""
from __future__ import annotations
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
failures: list[str] = []

def text(path: str) -> str:
    p = ROOT / path
    if not p.is_file():
        failures.append(f"missing required S5 file: {path}")
        return ""
    return p.read_text(encoding="utf-8", errors="replace")

def require(src: str, marker: str, label: str) -> None:
    if marker not in src:
        failures.append(f"{label}: missing {marker!r}")

def forbid(src: str, marker: str, label: str) -> None:
    if marker in src:
        failures.append(f"{label}: forbidden {marker!r}")

view = text("webui/src/features/security/SecurityView.vue")
chk_view = text("webui/src/features/security/ChkrootkitView.vue")
chk_api = text("webui/src/features/security/chkrootkit.api.ts")
chk_hook = text("webui/src/features/security/useChkrootkit.ts")
overview_view = text("webui/src/features/security/SecurityOverview.vue")
source_nav = text("webui/src/features/security/securityNavigation.ts")
overview = text("webui/src/features/security/useSecurityOverview.ts")
navigation = text("webui/src/features/security/useSecurityNavigation.ts")
model = text("internal/model/chkrootkit.go")
api = text("internal/api/chkrootkit.go")
client = text("internal/ipc/client.go")
dispatcher = text("cmd/netdaemon/dispatcher.go")
security_dispatcher = text("cmd/netdaemon/security_dispatcher.go")
executor = text("cmd/netdaemon/chkrootkit.go")
executor_tests = text("cmd/netdaemon/chkrootkit_test.go")
netdaemon_main = text("cmd/netdaemon/main.go")
store = text("internal/store/chkrootkit.go")
store_tests = text("internal/store/chkrootkit_test.go")
schema = text("internal/store/sqlite.go")
manager = text("cmd/manager/main.go")
api_tests = text("internal/api/chkrootkit_test.go")
installer = text("installer/install.sh")
doc = text("docs/features/security.md")
sqlite_schema = text("internal/store/sqlite.go")
manager_main = text("cmd/manager/main.go")
makefile = text("Makefile")
browser = text("webui/tools/behavior/run-browser-tests.mjs")

for m in (
    "import ChkrootkitView from './ChkrootkitView.vue'",
    "securityNav.selectSection('chkrootkit')",
    "<ChkrootkitView",
): require(view, m, "SecurityView S5")
for m in (
    'data-security-module="chkrootkit"', 'data-feature-status="chkrootkit-complete"', "Executar varredura", "Histórico",
    "Detecções normalizadas", "Verificações incompletas", "HOST LOCAL", "Net-Daemon",
    "chkrootkit.timer", "chkrootkit.service", "RUN_DAILY",
    "isoladamente não confirmam comprometimento", "openHistoryRun",
): require(chk_view, m, "chkrootkit UI")
for m in (
    "/api/security/chkrootkit/overview", "/api/security/chkrootkit/history",
    "/api/security/chkrootkit/runs/", "/api/security/chkrootkit/scan",
): require(chk_api, m, "chkrootkit frontend API")
for m in ("fetchChkrootkitOverview", "fetchChkrootkitHistory", "fetchChkrootkitRun", "startChkrootkitScan", "scanAllowed", "startPolling", "scan_state"):
    require(chk_hook, m, "chkrootkit frontend state")
for m in ("fetchChkrootkitOverview", "id: 'chkrootkit'", "signal_count", "schedule_safe"):
    require(overview, m, "Security overview S5")
for m in ("security.sources.value.length", "openSource", "Tetragon, Lynis e chkrootkit"):
    require(overview_view, m, "Security overview six-source UI")
require(source_nav, "Abrir chkrootkit", "Security source navigation")
for m in ("activeSection", "selectSection", "SECURITY_SECTION_EVENT", "#/security"):
    require(navigation, m, "chkrootkit local subtab navigation")
for marker in ("window.history.pushState", "/security?section="):
    forbid(navigation, marker, "chkrootkit local subtab routing")

for m in (
    "ChkrootkitRuntimeStatus", "Ready", "TimerMasked", "ServiceMasked", "ScheduleSafe", "ScanRunning", "IssueCode",
    "ChkrootkitFinding", "ChkrootkitScanResult", "ChkrootkitScanSummary", "ErrorCode", "ErrorMessage",
    "ChkrootkitRun", "ChkrootkitOverview",
): require(model, m, "chkrootkit model")
for m in (
    "GetChkrootkitStatus", "RunChkrootkitScan", "ActiveChkrootkitRun", "LatestChkrootkitRun",
    "ListChkrootkitRuns", "GetChkrootkitRun", "StartChkrootkitRun", "CompleteChkrootkitRun", "FailChkrootkitRun",
    "http.StatusAccepted", "executeScan", "chkrootkitPublicFailure", "chkrootkit scan failed",
): require(api, m, "chkrootkit API handler")
for m in ('"get_chkrootkit_status", "run_chkrootkit_scan"', "handleLocalSecurityRequest"):
    require(dispatcher, m, "local security IPC allowlist")
for m in ('case "get_chkrootkit_status":', 'case "run_chkrootkit_scan":'):
    require(security_dispatcher, m, "chkrootkit IPC dispatcher")
for m in ("GetChkrootkitStatus", "RunChkrootkitScan", "10*time.Minute+15*time.Second"):
    require(client, m, "chkrootkit IPC client")
for m in ('case "run_chkrootkit_scan":', "return 10 * time.Minute", '"get_chkrootkit_status"'):
    require(netdaemon_main, m, "Net-Daemon chkrootkit deadlines")

for m in (
    'chkrootkitBinaryPath  = "/usr/sbin/chkrootkit"', 'chkrootkitRuntimeDir  = "/usr/lib/chkrootkit"',
    "maxChkrootkitOutputBytes", "maxChkrootkitFindings", "TryLock",
    "validateChkrootkitRuntime", "os.ModeSymlink", "stat.Uid != 0", "0o022",
    '"-p", chkrootkitTrustedPath', "chkrootkitUnitState",
    "chkrootkitServiceActive", "chkrootkitDailyState", "syscall.O_NOFOLLOW",
    "ScheduleSafe", "another chkrootkit service scan is already active", "SECENTRAL requires it to be masked",
    "parseChkrootkitOutput", "finalizeChkrootkitOutput", "finalizeChkrootkitStreams", "chkrootkitOutputLooksComplete",
    "parseChkrootkitRecordPrefix", "parseChkrootkitVersionOutput", "describeChkrootkitOutput", "maxChkrootkitStderrBytes",
    'prefix: "searching for "', 'prefix: "checking "', "if search", "boundedChkrootkitText",
): require(executor, m, "privileged chkrootkit executor/parser")
for m in (
    "TestParseChkrootkitOutputNormalizesSignalsAndIncompleteTests",
    "TestParseChkrootkitOutputUnderstandsDebianSearchingRecords",
    "TestParseChkrootkitOutputRequiresRecognizedChecks",
    "TestBoundedChkrootkitTextPreservesValidUTF8",
    "TestClassifyChkrootkitDocumentedStatuses", "TestParseChkrootkitOutputKeepsInformationalChecksInTotal",
    "TestFinalizeChkrootkitOutputAcceptsCompleteStructuredOutputAfterCompatibleExit",
    "TestFinalizeChkrootkitOutputRejectsPartialStructuredOutputAfterNonZeroExit",
    "TestFinalizeChkrootkitOutputRejectsFatalExitEvenWithCompleteOutput",
    "TestParseChkrootkitVersionOutputAcceptsDebianVersionBanner",
    "TestParseChkrootkitOutputAcceptsSafeFormattingVariants",
    "TestFinalizeChkrootkitStreamsKeepsDiagnosticsOutOfStructuredReport",
    "TestFinalizeChkrootkitStreamsCanUseStructuredStderrFallback",
    "TestDescribeChkrootkitOutputIsStructuralAndRedacted",
): require(executor_tests, m, "chkrootkit parser regression tests")

for m in ("chkrootkit_scan_runs", "chkrootkit_findings", "FOREIGN KEY(run_id)", "ON DELETE CASCADE"):
    require(schema, m, "chkrootkit schema")
for m in (
    "maxStoredChkrootkitRuns = 100", "StartChkrootkitRun", "CompleteChkrootkitRun", "FailChkrootkitRun",
    "RecoverInterruptedChkrootkitRuns", "ActiveChkrootkitRun", "LatestChkrootkitRun",
    "ListChkrootkitRuns", "GetChkrootkitRun", "DELETE FROM chkrootkit_scan_runs",
): require(store, m, "chkrootkit store")
for m in ("TestChkrootkitRunLifecyclePersistsRunningCompletedAndFindings", "TestChkrootkitFailedRunPersistsSafeFailure", "TestChkrootkitInterruptedRunRecovery", "TestChkrootkitHistoryBoundKeepsLatestTerminalRuns"):
    require(store_tests, m, "chkrootkit lifecycle regression")

for m in ("TestChkrootkitScanReturnsAcceptedAndExposesRunningLifecycle", "TestChkrootkitScanFailurePersistsSafeErrorOnly", "TestChkrootkitPublicFailureClassifiesTimeoutAndParserFailure"):
    require(api_tests, m, "chkrootkit API lifecycle regression")

for m in (
    "NewChkrootkitHandler", "GET /api/security/chkrootkit/overview",
    "GET /api/security/chkrootkit/history", "GET /api/security/chkrootkit/runs/{id}",
    "POST /api/security/chkrootkit/scan", "auth.RoleOperator", "RecoverInterruptedChkrootkitRuns",
): require(manager, m, "chkrootkit route wiring")

for m in (
    "INSTALL_CHKROOTKIT=true", "--no-chkrootkit", "PACKAGES+=(chkrootkit)",
    "_chkrootkit_service_runtime_mask_created", "_chkrootkit_timer_runtime_mask_created",
    "cleanup_package_runtime_masks", "systemctl mask chkrootkit.timer chkrootkit.service",
    'print "RUN_DAILY=\\\"false\\\""',
    "/usr/sbin/chkrootkit", "/usr/lib/chkrootkit", "/etc/chkrootkit/chkrootkit.conf",
    "chkrootkit.service", "chkrootkit.timer",
): require(installer, m, "secure chkrootkit installation")
for marker in ("curl -fsSL", "curl | bash", "git clone https://github.com/Magentron/chkrootkit", "wget http"):
    forbid(installer.lower(), marker.lower(), "chkrootkit installer supply-chain policy")
for marker in ("systemctl enable chkrootkit", "systemctl start chkrootkit"):
    forbid(installer.lower(), marker.lower(), "chkrootkit must not auto-start")
for marker in ('exec.LookPath("chkrootkit")', '"/usr/local/sbin/chkrootkit"', '"/usr/local/bin/chkrootkit"'):
    forbid(executor, marker, "chkrootkit executor must use distro-controlled path")
for marker in ('json:"raw_output"', 'json:"stdout"', 'json:"stderr"'):
    forbid(model.lower(), marker, "raw chkrootkit command output must not cross IPC")

for m in (
    "S5", "chkrootkit", "sob demanda", "Host", "Gateway", "INFECTED",
    "não confirma", "chkrootkit.timer", "chkrootkit.service", "RUN_DAILY",
    "pacote assinado da distribuição via APT", "curl | bash",
): require(doc, m, "S5 documentation")
require(makefile, "python3 scripts/check-security-center-s5.py", "cumulative contract target")

# S5 remains the source-specific chkrootkit layer. Future cumulative phases may
# add read-only normalized projections, but correlation/enforcement must remain
# absent until their own phases.
for marker in ("POST /api/security/enforce", "POST /api/security/correlate"):
    forbid(manager_main, marker, "S7/S8 routes must not be introduced by scanner integration")
for m in ("Central de Segurança", "/api/security/chkrootkit/overview", "/api/security/chkrootkit/scan"):
    require(browser, m, "S5 browser scenario")

assets_dir = ROOT / "cmd/manager/web/app/assets"
embedded = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in assets_dir.glob("*.js")) if assets_dir.is_dir() else ""
for m in (
    "/api/security/chkrootkit/overview", "/api/security/chkrootkit/scan",
    "Executar varredura", "Detecções normalizadas", "Verificações incompletas", "chkrootkit.timer",
    "chkrootkit-complete",
): require(embedded, m, "embedded S5 frontend")

if failures:
    for failure in failures:
        print(f"FAIL: {failure}")
    raise SystemExit(1)
print("PASS: Security Center S5 chkrootkit execution, parser, persistence, UI and installer boundaries")

#!/usr/bin/env python3
"""Cumulative semantic guardrails for Security Center phase S6 (normalized findings)."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
failures=[]

def text(path):
    p=ROOT/path
    if not p.is_file(): failures.append(f"missing required S6 file: {path}"); return ""
    return p.read_text(encoding="utf-8", errors="replace")
def require(src, marker, label):
    if marker not in src: failures.append(f"{label}: missing {marker!r}")
def forbid(src, marker, label):
    if marker in src: failures.append(f"{label}: forbidden {marker!r}")

model=text("internal/model/security_findings.go")
store=text("internal/store/security_findings.go")
store_test=text("internal/store/security_findings_test.go")
schema=text("internal/store/sqlite.go")
api=text("internal/api/security_findings.go")
api_test=text("internal/api/security_findings_test.go")
manager=text("cmd/manager/main.go")
view=text("webui/src/features/security/SecurityView.vue")
findings_view=text("webui/src/features/security/SecurityFindingsView.vue")
findings_api=text("webui/src/features/security/security-findings.api.ts")
findings_hook=text("webui/src/features/security/useSecurityFindings.ts")
navigation=text("webui/src/features/security/useSecurityNavigation.ts")
css=text("webui/src/features/security/security.css")
doc=text("docs/features/security.md")
suricata=text("internal/suricata/manager.go")
suricata_test=text("internal/suricata/manager_test.go")
installer=text("installer/install.sh")
control=text("internal/suricata/control.go")
suricata_runtime=text("cmd/netdaemon/suricata_runtime.go")
makefile=text("Makefile")
browser=text("webui/tools/behavior/run-browser-tests.mjs")

for m in ("SecurityFinding", "SecurityFindingQuery", "SecurityFindingPage", "SourceRef", "Scope"):
    require(model,m,"S6 normalized finding model")
for m in ("CREATE VIEW security_findings AS", "'lynis' AS source", "'chkrootkit' AS source", "'posture' AS class", "'compromise_indicator' AS class", "source_ref"):
    require(schema,m,"S6 scanner normalization view")
for m in ("ListSecurityFindings", "FROM security_findings", "julianday(observed_at)", "limit+1"):
    require(store,m,"S6 normalized store")
for m in ("TestSecurityFindingsNormalizeWithoutCorrelating", "repeated runs must remain separate in S6"):
    require(store_test,m,"S6 store regression")
for m in ("NewSecurityFindingsHandler", "suricataFinding", "GetSuricataAlerts", "SourceErrors", "S6 não correlaciona nem aplica resposta automática"):
    require(api,m,"S6 findings API")
for m in ("TestSecurityFindingsMergesScannerAndSuricataWithoutCorrelation", "network_alert", "blocked"):
    require(api_test,m,"S6 API regression")
for m in ("NewSecurityFindingsHandler", 'GET /api/security/findings'):
    require(manager,m,"S6 route wiring")
for m in ("SecurityFindingsView", "['findings', 'Achados']"):
    require(view,m,"S6 Security navigation")
require(findings_view, 'data-feature-status="s6-normalized-findings"', "S6 phase marker")
for m in ("Observações normalizadas", "source_ref", "Proveniência", "data-security-module=\"findings\""):
    require(findings_view,m,"S6 findings UI")
for m in ("/api/security/findings", "source", "severity", "status", "from", "to"):
    require(findings_api,m,"S6 frontend API")
for m in ("fetchSecurityFindings", "reviewCount", "blockedCount", "sourceCount"):
    require(findings_hook,m,"S6 frontend state")
require(navigation,"SECURITY_SECTION_EVENT","S6 local findings navigation")
for m in (".security-findings-view", ".security-normalized-finding", ".security-filter-grid"):
    require(css,m,"S6 findings layout")
for m in ("S6", "Achados normalizados", "/api/security/findings", "sem correlação", "S7"):
    require(doc,m,"S6 documentation")

# Suricata bugfix delivered alongside S6: the command socket must not select
# the UNIX_SOCKET capture engine. AF_PACKET/NFQ remain capture modes; the YAML
# unix-command section owns only the control socket.
forbid(suricata,"--unix-socket=/run/suricata/secentral-command.socket","Suricata runtime capture/control separation")
forbid(installer,"--unix-socket=/run/suricata/secentral-command.socket","Suricata installer capture/control separation")
for m in ('SURICATA_CAPTURE_ARGS=', "RuntimeDirectory=suricata", " --af-packet"):
    require(suricata,m,"Suricata managed unit")
forbid(suricata,'$SURICATA_CAPTURE_ARGS',"Suricata capture mode environment expansion")
require(installer,'SURICATA_CAPTURE_ARGS="--af-packet"',"Suricata explicit IDS capture mode")
for m in ("unix-command:", "filename: /run/suricata/secentral-command.socket"):
    require(text("internal/template/writer.go"),m,"Suricata YAML control socket")
for m in ("capture-mode", "AF_PACKET", "NFQ"):
    require(control,m,"Suricata readiness capture validation")
require(suricata_runtime,"isSuricataStartupDiagnostic","Suricata startup diagnostics")
forbid(suricata_runtime,'strings.Contains(lower, "error")',"Suricata benign NFQ Errors 0 regression")
for m in ("must not select UNIX_SOCKET capture mode", 'SURICATA_CAPTURE_ARGS=\"--af-packet\"'):
    require(suricata_test,m,"Suricata regression test")

# The S6 normalized-finding layer remains read-only even after S7 adds a
# separate read-only correlation endpoint. S8 automated response is still absent.
for marker in ("POST /api/security/correlate", "POST /api/security/enforce", "auto_enforce", "automatic_enforcement"):
    forbid(manager+api,marker,"S8 automatic response must not be introduced into normalized findings")

for m in ("Central de Segurança S7", "/api/security/findings", "location.hash", "sid:900001", "source_ref"):
    require(browser,m,"cumulative S6 browser scenario")

require(makefile,"python3 scripts/check-security-center-s6.py","S6 cumulative contract target")
assets=ROOT/"cmd/manager/web/app/assets"
embedded="\n".join(p.read_text(encoding="utf-8",errors="replace") for p in assets.glob("*.js")) if assets.is_dir() else ""
for m in ("/api/security/findings", "Observações normalizadas", "source_ref"):
    require(embedded,m,"embedded S6 frontend")

if failures:
    for failure in failures: print(f"FAIL: {failure}")
    raise SystemExit(1)
print("PASS: Security Center S6 normalized findings and Suricata AF_PACKET/control-socket regression guardrails")

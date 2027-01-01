#!/usr/bin/env python3
"""Cumulative guardrails for Security Center S7: correlation + functional Security UI."""
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
failures=[]
def text(path):
    p=ROOT/path
    if not p.is_file(): failures.append(f"missing required S7 file: {path}"); return ""
    return p.read_text(encoding="utf-8", errors="replace")
def require(src, marker, label):
    if marker not in src: failures.append(f"{label}: missing {marker!r}")
def forbid(src, marker, label):
    if marker in src: failures.append(f"{label}: forbidden {marker!r}")
def asset_text(pattern, label):
    matches=sorted((ROOT/'cmd/manager/web/app/assets').glob(pattern))
    if len(matches) != 1:
        failures.append(f"{label}: expected one asset matching {pattern!r}, found {len(matches)}")
        return ""
    return matches[0].read_text(encoding="utf-8", errors="replace")

model=text("internal/model/security_correlations.go")
api=text("internal/api/security_correlations.go")
api_test=text("internal/api/security_correlations_test.go")
manager=text("cmd/manager/main.go")
client=text("internal/ipc/client.go")
dispatcher=text("cmd/netdaemon/security_dispatcher.go")
policies=text("cmd/netdaemon/tetragon_policies.go")
tetragon_api=text("internal/api/tetragon.go")
tetragon_view=text("webui/src/features/tetragon/TetragonView.vue")
tetragon_hook=text("webui/src/features/tetragon/useTetragon.ts")
tetragon_front_api=text("webui/src/features/tetragon/tetragon.api.ts")
settings_front_api=text("webui/src/features/settings/settings.api.ts")
tetragon_catalog=text("webui/src/features/tetragon/tetragon.catalog.ts")
security_view=text("webui/src/features/security/SecurityView.vue")
correlations_view=text("webui/src/features/security/SecurityCorrelationsView.vue")
correlations_hook=text("webui/src/features/security/useSecurityCorrelations.ts")
findings_hook=text("webui/src/features/security/useSecurityFindings.ts")
lynis=text("webui/src/features/security/LynisView.vue")
chk=text("webui/src/features/security/ChkrootkitView.vue")
chk_hook=text("webui/src/features/security/useChkrootkit.ts")
chk_daemon=text("cmd/netdaemon/chkrootkit.go")
chk_api=text("internal/api/chkrootkit.go")
installer=text("installer/install.sh")
session=text("webui/src/features/security/useSecuritySession.ts")
css=text("webui/src/features/security/security.css")
doc=text("docs/features/security.md")
browser=text("webui/tools/behavior/run-browser-tests.mjs")
makefile=text("Makefile")
embedded_security=asset_text("SecurityView-*.js", "embedded Security chunk")
embedded_entry=text("cmd/manager/web/app/assets/index.js")

for m in ("SecurityCorrelation", "SecurityCorrelationEvidence", "Confidence", "SourceRef", "Rationale", "Recommendation"):
    require(model,m,"S7 correlation model")
for m in ("securityCorrelationNetworkWindow", "securityCorrelationRuntimeWindow", "securityCorrelationHostWindow", "alertEndpointMatch", "nearestConnection", "nearestFirewallEvent", "nearestTetragonProcessEvent", "ProcessPID", "Evidence", "if connection == nil && firewall == nil", "SourceErrors"):
    require(api,m,"S7 conservative correlation engine")
for m in ("TestSecurityCorrelations", "PID", "RemotePort", "Protocol", "len(network.Evidence) < 3"):
    require(api_test,m,"S7 correlation regression tests")
for m in ("NewSecurityCorrelationsHandler", 'GET /api/security/correlations'):
    require(manager,m,"S7 read-only correlation route")
for marker in ('POST /api/security/correlations', 'PUT /api/security/correlations', 'POST /api/security/enforce', 'auto_enforce', 'automatic_enforcement'):
    forbid(manager+api,marker,"S8 automatic response boundary")

for m in ('PUT /api/tetragon/policies/{id}', 'auth.RoleAdmin'):
    require(manager,m,"Tetragon policy route")
for m in ('UpdateTetragonPolicy', 'update_tetragon_policy', '45*time.Second'):
    require(client+dispatcher,m,"Tetragon policy IPC")
for m in ('observe-sensitive-paths', 'observe-privilege-change', 'restartAndVerifyTetragon', 'previous policy state restored', 'refusing to overwrite or remove a drifted Tetragon policy file'):
    require(policies,m,"managed Tetragon observability policy")
for marker in ('exec.LookPath', 'yaml.Unmarshal', 'request.YAML', 'request.Content'):
    forbid(tetragon_api+policies,marker,"no arbitrary Tetragon policy payload")

for m in ("SecurityCorrelationsView", "['correlations', 'Correlações']", 'data-feature-status="s7-correlations"', 'class="tabs security-primary-tabs"'):
    require(security_view,m,"S7 Security shell")
for m in ('data-security-module="correlations"', 'Somente leitura', 'não prova causalidade', 'canOpenSecuritySource', 'security-evidence-list'):
    require(correlations_view,m,"S7 correlation UI")
for m in ('requestSequence', 'fetchSecurityCorrelations', 'highConfidenceCount'):
    require(correlations_hook,m,"S7 correlation request lifecycle")
require(findings_hook,'requestSequence',"S7 findings stale-request protection")
for m in ('canScan', 'canAdmin', 'Somente leitura'):
    require(session+lynis+chk,m,"Security RBAC UX")
for m in ('runtime_dependency', 'chkrootkitRequiredCommands', 'chkrootkitStartupDependencyFailure', 'missing_command'):
    require(chk_daemon+chk_api,m,"chkrootkit runtime dependency diagnosis")
for m in ('PACKAGES+=(chkrootkit)', 'PACKAGES+=(binutils procps iproute2 net-tools)', '_chkrootkit_required_commands', 'egrep grep find head id ls netstat ps sed strings uname xargs', 'chkrootkit bootstrap probe failed', 'runtime probe passed'):
    require(installer,m,"deterministic chkrootkit runtime dependencies")
for m in ('OS_FAMILY=""', 'OS_FAMILY="ubuntu"', 'OS_FAMILY="debian"', 'ID_LIKE', 'Ubuntu and derivatives', 'Debian and derivatives'):
    require(installer,m,"Ubuntu/Debian family platform contract")
for m in ('"egrep"', '"netstat"', '": not found"'):
    require(chk_daemon,m,"Debian-family chkrootkit bootstrap compatibility")
for m in ('chkrootkitExecutionEnvironment', 'chkrootkitExecutablePath', 'egrep=', 'find=', 'Invalid fstype: nfs', 'trusted grep/find bootstrap was rejected'):
    require(chk_daemon,m,"fail-closed chkrootkit -n bootstrap compatibility")
for m in ('_chkrootkit_grep_path', '_chkrootkit_find_path', 'egrep="$_chkrootkit_grep_path -E"', 'find="$_chkrootkit_find_path"', 'chkrootkit -n bootstrap compatibility failure persisted', 'runtime probe passed with -n and trusted bootstrap commands'):
    require(installer,m,"installer chkrootkit -n bootstrap compatibility")
require(chk_api,'runtime_compatibility',"chkrootkit NFS compatibility public failure")
require(chk_hook,"Dependência ausente","chkrootkit dependency UX")
require(chk_api,'runtime.IssueCode == "runtime_dependency"',"chkrootkit dependency preflight")
if chk_hook.find("runtime.issue_code === 'runtime_dependency'") > chk_hook.find('!runtime.schedule_safe'):
    failures.append("chkrootkit dependency UX: dependency state must take precedence over unevaluated schedule")
if embedded_security.find('runtime.issue_code===`runtime_dependency`') > embedded_security.find('!runtime.schedule_safe'):
    failures.append("embedded chkrootkit dependency UX: dependency state must take precedence over unevaluated schedule")
for m in ('saveGeneralSettings', 'modeCandidate', 'modeDirty', 'setPolicy'):
    require(tetragon_hook,m,"real Tetragon mode/policy controls")
for m in ('fetchGeneralSettings', 'saveGeneralSettings', 'updateTetragonPolicy'):
    require(tetragon_hook,m,"real Tetragon frontend controls")
require(settings_front_api,'/api/settings/general',"real operational-mode settings API")
require(tetragon_front_api,'/api/tetragon/policies/',"real Tetragon policy API")
for m in ('Aplicar modo', 'tetragon-policy-card', 'UiSwitch', 'runProbe(true)', 'Caminhos sensíveis gerenciados', 'integritySignals'):
    require(tetragon_view,m,"functional Tetragon controls")
for m in ('observe-sensitive-paths', 'observe-privilege-change'):
    require(text('webui/src/features/tetragon/tetragon.catalog.ts'),m,"Tetragon policy catalog")
for marker in ('deny-unknown-bpf', 'enforcement-future'):
    forbid(text('webui/src/features/tetragon/tetragon.catalog.ts'),marker,"no decorative Tetragon policy controls")
for marker in ('Prévia visual habilitada', 'não produz TracingPolicy', 'MOCKUP'):
    forbid(tetragon_view,marker,"no visual-only Tetragon controls")

for m in ('.security-actionbar', '.security-primary-tabs', '.security-section-heading', '.security-stats-strip', '.security-source-grid', '.security-correlation-list'):
    require(css,m,"Security visual system")
for marker in ('.security-module-tab', '.security-overview-strip', '.security-context-badges'):
    forbid(css,marker,"obsolete Security-specific visual primitives")

assets=ROOT/'cmd/manager/web/app/assets'
embedded='\n'.join(p.read_text(encoding='utf-8',errors='replace') for p in assets.glob('*.js')) if assets.is_dir() else ''
index=text('cmd/manager/web/app/index.html')
for m in ('SecurityView-', '/api/security/correlations', 'Correlações', '/api/settings/session', '/api/tetragon/policies/', 'Aplicar modo'):
    require(embedded,m,"embedded S7 Security frontend")
require(embedded_entry,'assets/SecurityView-',"embedded S7 Security stylesheet")
require(embedded_security,'data-security-ui-revision',"Security renderer revision marker")
require(embedded_entry,'SecurityView-',"hashed Security lazy import")
for marker in ('SecurityView-S6.js', 'security-center-s6.css', 'Prévia visual habilitada', 'security-module-tab'):
    forbid(embedded+index,marker,"stale embedded Security asset")

for m in ('S7', 'GET /api/security/correlations', 'Correlações', 'Tetragon', 'S8'):
    require(doc,m,"S7 documentation")
for m in ('Central de Segurança S7', '/api/security/correlations', 'location.hash', '/api/tetragon/policies/', '/api/settings/general'):
    require(browser,m,"S7 browser scenario")
require(makefile,'python3 scripts/check-security-center-s7.py',"S7 cumulative contract target")

if failures:
    for failure in failures: print(f"FAIL: {failure}")
    raise SystemExit(1)
print("PASS: Security Center S7 correlation, functional Tetragon controls and Security UI consolidation")

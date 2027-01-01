#!/usr/bin/env python3
"""Cumulative guardrails for Security Center phase S3 (live overview)."""
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
failures=[]
def text(path):
    p=ROOT/path
    if not p.is_file(): failures.append(f"missing required S3 file: {path}"); return ""
    return p.read_text(encoding="utf-8")
def require(src, marker, label):
    if marker not in src: failures.append(f"{label}: missing {marker!r}")
def forbid(src, marker, label):
    if marker in src: failures.append(f"{label}: forbidden {marker!r}")
view=text("webui/src/features/security/SecurityView.vue")
overview=text("webui/src/features/security/SecurityOverview.vue")
behavior=text("webui/src/features/security/useSecurityOverview.ts")
navigation=text("webui/src/features/security/useSecurityNavigation.ts")
css=text("webui/src/features/security/security.css")
doc=text("docs/features/security.md")
browser=text("webui/tools/behavior/run-browser-tests.mjs")
for m in ("import SecurityOverview from './SecurityOverview.vue'",'<SecurityOverview',"['overview', 'Visão geral']"):
    require(view,m,"SecurityView S3")
for m in ("fetchTetragonOverview","fetchIdsOverview","fetchFirewallStatus","fetchDnsStatus","fetchDnsStats","Promise.allSettled","useShellRuntimeState"):
    require(behavior,m,"S3 real-source aggregation")
for m in ("score","risk_score","security_score","Math.random","demo","mock"):
    forbid(behavior.lower(),m,"S3 must not invent security posture")
for m in ('data-security-overview="live"',"Fontes consultadas","Com atenção","Limite de responsabilidade","securitySourceActionLabel"):
    require(overview,m,"S3 overview UI")
for m in ("activeSection", "selectSection", "SECURITY_SECTION_EVENT", "#/security"):
    require(navigation,m,"S3 internal navigation")
for marker in ("window.history.pushState", "/security?section="):
    forbid(navigation,marker,"S3 local-tab routing")
for m in (".security-source-grid",".security-stats-strip"):
    require(css,m,"S3 overview layout")
for m in ("S3","Visão geral","Tetragon + Suricata + Firewall + DNS"):
    require(doc,m,"S3 documentation")
for m in ("Central de Segurança","/api/tetragon/overview","/api/ids/overview","/api/firewall/status"):
    require(browser,m,"cumulative Security browser scenario")
assets_dir=ROOT/"cmd/manager/web/app/assets"
embedded="\n".join(p.read_text(encoding="utf-8",errors="replace") for p in assets_dir.glob("*.js")) if assets_dir.is_dir() else ""
for m in ("Postura de segurança","Fontes consultadas","Abrir Tetragon"):
    require(embedded,m,"embedded S3 overview")
if failures:
    [print(f"FAIL: {x}") for x in failures]; raise SystemExit(1)
print("PASS: Security Center S3 keeps the live Tetragon + Suricata + Firewall + DNS overview")

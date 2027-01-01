#!/usr/bin/env python3
"""Cumulative guardrails for the Security Center foundation introduced in S1."""
from __future__ import annotations
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
failures=[]
def text(path):
    p=ROOT/path
    if not p.is_file(): failures.append(f"missing required Security Center file: {path}"); return ""
    return p.read_text(encoding="utf-8")
def require(src, marker, label):
    if marker not in src: failures.append(f"{label}: missing {marker!r}")
def forbid(src, marker, label):
    if marker in src: failures.append(f"{label}: forbidden {marker!r}")
registry=text("webui/src/app/pageRegistry.ts"); sidebar=text("webui/src/app/AppSidebar.vue")
security=text("webui/src/features/security/SecurityView.vue"); css=text("webui/src/features/security/security.css")
installer=text("installer/install.sh"); api=text("webui/src/features/tetragon/tetragon.api.ts"); daemon=text("cmd/netdaemon/tetragon.go")
doc=text("docs/features/security.md")
for m in ("id: 'tetragon'", "title: 'Segurança — Central de Segurança'", "label: 'Segurança'", "icon: 'shield-check'", "import('@/features/security/SecurityView.vue')"): require(registry,m,"page registry foundation")
require(sidebar,"pages: ['network', 'system', 'tetragon', 'logs']","sidebar foundation")
forbid(sidebar,"page === 'tetragon' ? 'tetragon-nav-item'","sidebar identity")
forbid(sidebar,"if (page === 'tetragon') return 'Módulo não instalado'","security center status")
for m in ("import TetragonView from '@/features/tetragon/TetragonView.vue'", 'id="page-security"', 'data-native-view="security"', '<TetragonView'): require(security,m,"SecurityView foundation")
require(css,".security-page > .security-current-module","embedded Tetragon layout")
for m in ("/api/tetragon/overview","/api/tetragon/events","/api/tetragon/probe"): require(api,m,"Tetragon API preservation")
for m in ("unix.O_NOFOLLOW","maxTetragonLogReadBytes","redactTetragonText"): require(daemon,m,"Tetragon daemon preservation")
for m in ("curl -fsSL","releases/latest/download/install.sh | bash"): forbid(installer,m,"installer remote-script policy")
require(installer,"https://tetragon.io/docs/installation/package/","official Tetragon install guidance")
require(installer,"SECENTRAL dashboard → Segurança → Iniciar observação","navigation guidance")
require(installer,"não executa scripts remotos nem habilita este serviço","installer opt-in boundary")
for m in ("S1","#/security","#/tetragon","curl | bash","Host","Gateway"): require(doc,m,"Security Center documentation")

assets_dir = ROOT / "cmd/manager/web/app/assets"
security_chunks = sorted(assets_dir.glob("SecurityView-*.js"))
if not security_chunks:
    failures.append("embedded frontend has no Security Center page chunk")
embedded_js = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in assets_dir.glob("*.js")) if assets_dir.is_dir() else ""
require(embedded_js, "Segurança — Central de Segurança", "embedded Security navigation")
require(embedded_js, "./SecurityView-", "embedded Security lazy chunk")
forbid(embedded_js, "title:`Tetragon — Runtime eBPF`,label:`Tetragon`", "embedded legacy Tetragon navigation")

if failures:
    [print(f"FAIL: {x}") for x in failures]; raise SystemExit(1)
print("PASS: Security Center S1 foundation and installer guardrails remain preserved")

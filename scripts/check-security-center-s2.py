#!/usr/bin/env python3
"""Cumulative guardrails for Security Center phase S2 (Tetragon nested in Security)."""
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
failures=[]
def text(path):
    p=ROOT/path
    if not p.is_file(): failures.append(f"missing required S2 file: {path}"); return ""
    return p.read_text(encoding="utf-8")
def require(src, marker, label):
    if marker not in src: failures.append(f"{label}: missing {marker!r}")
def forbid(src, marker, label):
    if marker in src: failures.append(f"{label}: forbidden {marker!r}")
view=text("webui/src/features/security/SecurityView.vue")
navigation=text("webui/src/features/security/useSecurityNavigation.ts")
api=text("webui/src/features/tetragon/tetragon.api.ts")
registry=text("webui/src/app/pageRegistry.ts")
doc=text("docs/features/security.md")
for m in (
    "import TetragonView from '@/features/tetragon/TetragonView.vue'",
    "securityNav.selectSection('tetragon')",
    '<TetragonView',
    'data-security-module="tetragon"',
): require(view,m,"SecurityView S2")
for m in ("activeSection", "selectSection", "SECURITY_SECTION_EVENT", "#/security"):
    require(navigation,m,"S2 Tetragon nested navigation")
for marker in ("window.history.pushState", "/security?section="):
    forbid(navigation,marker,"S2 local-tab routing")
for m in ("/api/tetragon/overview","/api/tetragon/events","/api/tetragon/probe"):
    require(api,m,"Tetragon API unchanged")
for m in ("title: 'Segurança — Central de Segurança'","label: 'Segurança'","import('@/features/security/SecurityView.vue')"):
    require(registry,m,"Security registry S2")
forbid(view,"/api/","SecurityView must not bypass feature API modules")
for m in ("S2","Tetragon","#/security"):
    require(doc,m,"S2 documentation")
assets_dir = ROOT / "cmd/manager/web/app/assets"
embedded = "\n".join(p.read_text(encoding="utf-8",errors="replace") for p in assets_dir.glob("*.js")) if assets_dir.is_dir() else ""
for m in ("Central de Segurança","Tetragon"):
    require(embedded,m,"embedded S2 Tetragon")
if failures:
    [print(f"FAIL: {x}") for x in failures]; raise SystemExit(1)
print("PASS: Security Center S2 keeps Tetragon nested under Security without breaking its contracts")

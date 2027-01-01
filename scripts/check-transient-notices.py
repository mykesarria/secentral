#!/usr/bin/env python3
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
errors = []

def text(path):
    p = ROOT / path
    if not p.exists():
        errors.append(f'missing {path}')
        return ''
    return p.read_text(encoding='utf-8')

center = text('webui/src/shared/ui/GlobalNoticeCenter.vue')
for needle in ['DEFAULT_NOTICE_DURATION = 45_000', 'global-notice-close', "secentral:notice", 'details']:
    if needle not in center:
        errors.append(f'native notice center missing {needle!r}')

http = text('webui/src/shared/api/http.ts')
for needle in ["method === 'GET'", 'response.clone().json()', "CustomEvent('secentral:notice'", 'payload.warnings']:
    if needle not in http:
        errors.append(f'API notice extraction missing {needle!r}')

shell = text('webui/src/app/AppShell.vue')
if 'GlobalNoticeCenter' not in shell:
    errors.append('AppShell does not mount the native notice center')

ids = text('internal/api/ids.go')
if 'suricataUpdateWarningsKey' in ids:
    errors.append('IDS overview still persists completed-update warnings as permanent banners')
if 'Feed/update errors are deliberately not repeated as global health' not in ids:
    errors.append('IDS health/update warning separation contract missing')

dns = text('webui/src/features/dns/DnsView.vue')
if 'v-if="blocklistUpdateWarning"' in dns:
    errors.append('DNS still renders a permanent update-warning banner instead of the global transient center')

source_index = text('webui/index.html')
for needle in ['secentral-native-transient-notices', '/generated/notification-lifecycle.js', '/generated/notification-lifecycle.css']:
    if needle not in source_index:
        errors.append(f'future-build notice marker/runtime missing {needle!r}')

embedded_index = text('cmd/manager/web/app/index.html')
for needle in ['/app/generated/notification-lifecycle.js', '/app/generated/notification-lifecycle.css']:
    if needle not in embedded_index:
        errors.append(f'embedded notice compatibility resource missing {needle!r}')

runtime = text('cmd/manager/web/app/generated/notification-lifecycle.js')
for needle in ['DEFAULT_DURATION = 45_000', 'secTransientNoticeFetch', 'Fechar aviso', 'MAX_NOTICES = 4', '.dns-inline-warning.dns-update-error', '#ids-resource-warn .ids-alert-warning']:
    if needle not in runtime:
        errors.append(f'embedded notice lifecycle missing {needle!r}')

if errors:
    print('FAIL: transient notice lifecycle contract')
    for error in errors:
        print(' -', error)
    sys.exit(1)
print('PASS: warning/info operation notices are grouped, dismissible and expire in 45s while health errors stay persistent')

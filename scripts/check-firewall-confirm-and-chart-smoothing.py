#!/usr/bin/env python3
from pathlib import Path
import re

from embedded_assets import unique_embedded_asset
import sys

ROOT = Path(__file__).resolve().parents[1]
errors = []

def require(path, needle, label):
    text = (ROOT / path).read_text(encoding='utf-8')
    if needle not in text:
        errors.append(f'{label}: missing {needle!r} in {path}')
    return text

chart = require('webui/src/features/dashboard/useDashboardCharts.ts', 'LIVE_FRAME_RATE = 30', 'OPNsense-style realtime chart cadence')
for needle in [
    'const LIVE_WINDOW_MS = 60_000',
    'const LIVE_PRESENTATION_DELAY_MS = 2_000',
    'const LIVE_FRAME_RATE = 30',
    'const LIVE_FRAME_INTERVAL_MS = 1000 / LIVE_FRAME_RATE',
    'interface LiveChartPoint',
    'function appendLiveSample',
    'function updateLiveViewport',
    "type: 'linear'",
    "cubicInterpolationMode: 'monotone'",
    'normalized: true',
    'requestAnimationFrame(renderFrame)',
    'now - LIVE_PRESENTATION_DELAY_MS',
    'maximum - LIVE_WINDOW_MS',
    'Math.max(0, Math.round(next.drops))',
    'Math.max(0, Math.round(next.passes))',
    'integerTicks: true',
    "grace: '22%'",
    'suggestedMax: 2',
]:
    if needle not in chart:
        errors.append(f'realtime chart contract missing {needle!r}')
for forbidden in [
    'applySymmetricBlur',
    'smoothDiscretePresentation',
    'DISPLAY_FILTER_TAU_RATIO',
    'SCROLL_INTERVAL',
    'CHART_POINTS',
    "cubicInterpolationMode: 'default'",
]:
    if forbidden in chart:
        errors.append(f'realtime chart contract still contains legacy smoother {forbidden!r}')
if 'function loadYAxisMaximum' in chart:
    errors.append('CPU load axis must remain data-driven instead of returning to a fixed core-count ceiling')
for needle in [
    "type DashboardChartGroup = 'load' | 'io' | 'traffic' | 'block' | 'dns'",
    'load: [true, true, true]',
    "loadCanvas.value,\n        'load'",
]:
    if needle not in chart:
        errors.append(f'CPU load three-series visibility contract missing {needle!r}')

shell_runtime = require('webui/src/app/useShellRuntime.ts', 'realtimeMetrics', 'realtime chart / dashboard UI decoupling')
for needle in [
    'const realtimeMetrics = shallowRef<DashboardMetrics>',
    'scheduleDashboardMetricsCommit(next)',
    'METRICS_COMMIT_KEYS',
    'requestIdleCallback',
    'commitDashboardMetrics',
    'metricValueEqual',
    'realtimeMetrics.value = next',
]:
    if needle not in shell_runtime:
        errors.append(f'realtime dashboard decoupling contract missing {needle!r}')

if 'requestAnimationFrame(commitDashboardMetricsGroup)' in shell_runtime or 'METRICS_COMMIT_GROUPS' in shell_runtime:
    errors.append('Dashboard metrics must not be spread across consecutive animation frames')

netdaemon_dns = require('cmd/netdaemon/suricata_runtime.go', 'dnsPolicyPollInterval = 2 * time.Second', 'DNS statistics collector cadence')
for needle in [
    'func (d *Dispatcher) runDNSPolicyCollector',
    'time.NewTicker(dnsPolicyPollInterval)',
    'attachDNSPolicyMetrics is deliberately cache-only',
]:
    if needle not in netdaemon_dns:
        errors.append(f'DNS statistics freshness contract missing {needle!r}')
main_go = require('cmd/netdaemon/main.go', 'go disp.runDNSPolicyCollector(ctx)', 'DNS statistics background collector lifecycle')
dashboard_runtime = require('webui/src/features/dashboard/useDashboard.ts', 'dnsCounterBaseline', 'exact DNS event-count sampling')
for needle in [
    'previousDNSBlockedTotal',
    'previousDNSAllowedTotal',
    'dnsBlockedSample = blockedTotal - previousDNSBlockedTotal',
    'dnsAllowedSample = allowedTotal - previousDNSAllowedTotal',
    'drops: dnsBlockedSample',
    'passes: dnsAllowedSample',
]:
    if needle not in dashboard_runtime:
        errors.append(f'exact DNS event-count contract missing {needle!r}')

dashboard_view = require('webui/src/features/dashboard/DashboardView.vue', 'dashboard-traffic-inline-legend', 'traffic legend layout')
dashboard_css = require('webui/src/features/dashboard/dashboard.css', '.dashboard-traffic-inline-legend', 'traffic chart/legend layout')
for needle in ['minmax(0, .90fr)', 'minmax(0, 1.40fr)']:
    if needle not in dashboard_css:
        errors.append(f'dashboard health balance contract missing {needle!r}')
if not re.search(
    r'<div class="card-body dashboard-chart-body dashboard-traffic-chart-body">\s*<canvas\s+id="trafficChart".*?</canvas>\s*</div>\s*<div id="traffic-legend" class="dashboard-chart-legend dashboard-traffic-inline-legend">',
    dashboard_view,
    re.DOTALL,
):
    errors.append('traffic legend must remain a direct child after the chart body')
for needle in [
    'dedicated responsive chart container',
    'padding: 0 16px !important;',
    '.dashboard-traffic-card > .dashboard-traffic-inline-legend',
    'position: static;',
    'height: 100% !important;',
    '.dashboard-dns-donut-chart-container > canvas',
    'z-index: 1;',
    '.dashboard-dns-donut-center',
    'z-index: 0;',
    '.dashboard-telemetry-bar',
    'transition: transform 180ms linear;',
]:
    if needle not in dashboard_css:
        errors.append(f'traffic chart/legend or compositor telemetry contract missing {needle!r}')
legend_block = dashboard_css.split(
    '.dashboard-traffic-card > .dashboard-traffic-inline-legend',
    1,
)[1].split('}', 1)[0]
# The legend stays horizontal through selector specificity, and wraps so that the
# four-item Gateway legend never overflows a narrow card.
for needle in ['flex-direction: row;', 'flex-wrap: wrap;', 'justify-content: center;']:
    if needle not in legend_block:
        errors.append(f'traffic legend layout contract missing {needle!r}')
if 'position: absolute' in legend_block:
    errors.append('traffic legend must not use absolute positioning')
if '<Motion\n            as="div"\n            :id="cpuBarId"' in require(
    'webui/src/features/dashboard/components/DashboardServiceRow.vue',
    'dashboard-telemetry-bar',
    'service telemetry compositor bars',
):
    errors.append('service telemetry bars must not use motion-v springs on every metrics snapshot')

dashboard = require('webui/src/features/dashboard/DashboardView.vue', 'function metricCardMotion', 'reversible Dashboard metric hover')
for needle in ['const hoveredMetricCard = ref<number | null>(null)', 'function setMetricCardHover']:
    if needle not in dashboard:
        errors.append(f'Dashboard metric hover state contract missing {needle!r}')
if dashboard.count('@hover-start="setMetricCardHover(') != 4:
    errors.append('Dashboard metric hover contract requires four hover-start handlers')
if dashboard.count('@hover-end="setMetricCardHover(null)"') != 4:
    errors.append('Dashboard metric hover contract requires four hover-end handlers')
# The Dashboard must not run a selector-wide stagger/filter intro on every
# mount. That animation generated invalid ``opacity/filter: undefined`` style
# writes in Firefox and adds avoidable main-thread work next to the 30 FPS
# realtime charts. Per-card hover/micro-interactions remain intact.
if 'animateDashboard(' in dashboard or 'stagger(' in dashboard:
    errors.append('Dashboard must not restore the selector-wide stagger intro')

try:
    embedded = unique_embedded_asset(ROOT, 'DashboardView-*.js').read_text(encoding='utf-8')
except AssertionError:
    errors.append('embedded DashboardView asset missing')
    embedded = ''
if embedded:
    # Vite/esbuild may rename every local symbol on a clean build. Assert the
    # compiled mathematical/browser primitives instead of coupling this
    # contract to one minifier run; the exact algorithm is checked above in
    # the TypeScript source.
    for needle in ['6e4', '2e3', 'requestAnimationFrame(', 'cubicInterpolationMode:`monotone`']:
        if needle not in embedded:
            errors.append(f'embedded realtime chart contract missing {needle!r}')

confirm = require('cmd/netdaemon/firewall_confirm.go', 'time.AfterFunc', 'Net-Daemon timeout rollback')
for needle in ['handleFirewallPreview', 'handleFirewallConfirm', 'handleFirewallCancel', 'rollbackFirewallPreview', 'persistRecoveryFirewall']:
    if needle not in confirm:
        errors.append(f'firewall commit-confirm daemon contract missing {needle!r}')
preview_body = confirm.split('func (d *Dispatcher) handleFirewallPreview', 1)[1].split('func (d *Dispatcher) handleFirewallConfirm', 1)[0]
if 'persistRecoveryFirewall' in preview_body:
    errors.append('temporary preview must not persist the recovery firewall before operator confirmation')

handlers = require('internal/api/handlers.go', 'firewallConfirmWindow = 60 * time.Second', '60 second commit-confirm window')
for needle in ['beginFirewallPreview', 'ConfirmPendingChange', 'CancelPendingChange', 'http.StatusAccepted']:
    if needle not in handlers:
        errors.append(f'Manager commit-confirm contract missing {needle!r}')

main = require('cmd/manager/main.go', 'POST /api/firewall/pending/{id}/confirm', 'confirm route')
if 'DELETE /api/firewall/pending/{id}' not in main or 'GET /api/firewall/pending' not in main:
    errors.append('pending firewall status/cancel routes missing')

runtime = require('cmd/manager/web/app/generated/firewall-commit-confirm.js', 'Manter alteração', 'embedded compatibility confirmation UI')
for needle in ['Reverter agora', '/api/firewall/pending/', 'window.fetch = async function secFirewallSafeFetch']:
    if needle not in runtime:
        errors.append(f'embedded commit-confirm UI missing {needle!r}')

web_index = require('webui/index.html', 'secentral-native-firewall-commit-confirm', 'native frontend marker')
if '/generated/firewall-commit-confirm.js' not in web_index:
    errors.append('future frontend builds must retain the guarded compatibility runtime')

if errors:
    print('FAIL: firewall commit-confirm / chart smoothing contract')
    for error in errors:
        print(' -', error)
    sys.exit(1)
print('PASS: 30 FPS delayed realtime charts, exact DNS samples, reversible metric hover and 60s firewall commit-confirm invariants are present')

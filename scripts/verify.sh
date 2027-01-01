#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'PASS: %s\n' "$*"; }

command -v go >/dev/null || fail "Go is not installed"
required_go=$(awk '/^go / {print $2; exit}' go.mod)
installed_go=$(GOTOOLCHAIN=local go env GOVERSION | sed 's/^go//')
if [ "$(printf '%s\n%s\n' "$required_go" "$installed_go" | sort -V | head -n1)" != "$required_go" ]; then
  fail "Go $required_go or newer is required; installed $installed_go"
fi
pass "Go toolchain $installed_go"

command -v python3 >/dev/null || fail "python3 is not installed"
make check-contracts
pass "cumulative phases 1-6 backend/API, IPC, module-integrity, preservation and source-layout contracts"

command -v node >/dev/null || fail "Node.js is not installed"
command -v npm >/dev/null || fail "npm is not installed"
(
  cd webui
  npm ci
  npm run build
)
[ -f cmd/manager/web/app/index.html ] \
  || fail "Vue production index was not produced"
make check-contracts
node webui/tools/build/check-asset-graph.mjs
node webui/tools/build/check-embedded-js-syntax.mjs
node webui/tools/behavior/check-connections-identity.mjs
pass "Vue type-check, production build, cumulative module contracts, embedded JS syntax, asset graph and Connections invariants"

unformatted=$(gofmt -l cmd internal)
[ -z "$unformatted" ] || fail "gofmt required:\n$unformatted"
pass "gofmt"

go mod verify
pass "module checksums"

go test -race ./...
pass "unit tests and race detector"

go vet ./...
pass "go vet"

make build
[ -x dist/secentral-manager ] || fail "manager binary was not produced"
[ -x dist/secentral-netdaemon ] || fail "netdaemon binary was not produced"
pass "both production binaries compile"

for script in installer/install.sh installer/uninstall.sh installer/lib/*.sh scripts/package-source.sh scripts/package-evidence.sh; do
  bash -n "$script"
done
pass "installer and packaging shell syntax"

bash scripts/test-installer-go.sh
pass "installer Go discovery"

bash scripts/test-installer-packages.sh
pass "installer package availability preflight"

bash scripts/test-installer-port.sh
pass "installer management-port preflight"

bash scripts/test-uninstaller.sh
pass "pre-install state record and uninstaller"

bash -n scripts/doctor.sh
pass "doctor shell syntax"

grep -q 'ApplyRules(ctx, rules)' cmd/manager/main.go \
  || fail "firewall boot sync is not sending typed rules"
! grep -q 'json.Marshal(rules)' cmd/manager/main.go \
  || fail "firewall rules are still double-encoded"
! grep -q 'interface: 0.0.0.0' installer/install.sh \
  || fail "Unbound installer still binds all IPv4 addresses"
grep -q 'net.netfilter.nf_conntrack_acct = 1' installer/install.sh \
  || fail "conntrack accounting sysctl is missing"
grep -q 'Group=secentral-dnstap' configs/systemd/secentral-manager.service \
  || fail "manager runtime directory is not owned by the dnstap group"
grep -q 'module-config: "respip validator iterator"' configs/unbound/secentral.conf \
  || fail "Unbound RPZ module chain is missing"
grep -q 'ip-freebind: yes' configs/unbound/secentral.conf \
  || fail "Unbound cannot survive the managed LAN/VLAN restore window at boot"
grep -q '^rpz:' configs/unbound/secentral-rpz.conf \
  || fail "Unbound RPZ top-level fragment is missing"
grep -q '\$ORIGIN secentral.rpz\.' configs/unbound/secentral.rpz \
  || fail "empty RPZ seed zone is invalid"
! grep -R -E -q --exclude-dir=web 'include[^[:cntrl:]]*secentral[^[:cntrl:]]*blocklist' configs installer internal cmd \
  || fail "obsolete local-zone blocklist include is still referenced"
grep -q 'PassthruDescendants' internal/blocklist/manager.go \
  || fail "RPZ exact/subtree exception semantics are missing"
grep -q 'BlockDescendants' internal/blocklist/manager.go \
  || fail "RPZ descendants-only block semantics are missing"
grep -q 'https://big.oisd.nl/unbound' internal/blocklist/manager.go \
  || fail "OISD Big is not using its official Unbound feed"
grep -R -q --include='*.go' 'CompactRPZPolicy' cmd/netdaemon \
  || fail "aggregate RPZ compaction is missing"
grep -R -q --include='*.go' 'case "auto"' cmd/netdaemon \
  || fail "automatic DNS list format detection is not wired into the daemon"
grep -q 'NativeExceptions' internal/blocklist/manager.go \
  || fail "native RPZ PASSTHRU records are not merged"
grep -q 'SECENTRAL_BLOCKLIST_MAX_RPZ_RECORDS=' installer/install.sh \
  || fail "large-feed RPZ safety limits are not installed"
grep -q 'SECENTRAL_BLOCKLIST_SOURCE_CACHE=' installer/install.sh \
  || fail "last-known-good blocklist source cache is not configured"
grep -R -q --include='*.go' 'ApplyIPBlocklist' cmd/netdaemon \
  || fail "IP feeds are not applied to nftables"
grep -q 'blocklist_ipv4' internal/netlink/firewall.go \
  || fail "persistent nftables IPv4 blocklist set is missing"
grep -q 'blocklist_ipv6' internal/netlink/firewall.go \
  || fail "persistent nftables IPv6 blocklist set is missing"
grep -R -q --include='*.go' 'family.*TEXT NOT NULL' internal/store \
  || fail "firewall address-family persistence is missing"
grep -q 'GatewayIPv6.*gateway_ipv6' internal/netlink/metrics.go \
  || fail "dashboard IPv6 gateway telemetry is missing"
grep -R -q --include='*.go' 'ip_cidrs_ipv6' cmd/netdaemon \
  || fail "IPv6 blocklist result counters are missing"
grep -q 'SECENTRAL_IP_BLOCKLIST_STATE=' installer/install.sh \
  || fail "IP blocklist state path is not installed"
! grep -R -q 'WriteNftablesSet\|SECENTRAL_NFT_BLOCKLIST' cmd internal installer configs \
  || fail "obsolete executable nftables blocklist path is still referenced"
grep -R -q --include='*.go' 'dns_records' cmd/netdaemon \
  || fail "structured RPZ record counters are missing"
grep -q 'http.Redirect(w, r, "/app/", http.StatusFound)' cmd/manager/main.go \
  || fail "authenticated root does not enter the Vue interface"
grep -q "window.location.replace('/app/')" webui/legacy/login.html \
  || fail "login success does not enter the Vue interface"
pass "service and RPZ integration invariants"

grep -q 'GET /api/connections/timeline' cmd/manager/main.go \
  || fail "authenticated connection timeline route is missing"
grep -R -q --include='*.go' 'AggregateConnectionTimeline' internal/store \
  || fail "SQLite connection timeline aggregation is missing"
grep -R -q --include='*.go' 'AggregateTopConnections' internal/store \
  || fail "SQLite top-connections aggregation is missing"
grep -R -q --include='*.go' 'idx_connection_logs_observed_at' internal/store \
  || fail "connection timeline expression index is missing"
grep -q "const SCROLL_INTERVAL = 125" webui/src/features/connections/useConnectionChart.ts \
  || fail "connection chart smooth scroll interval changed unexpectedly"
grep -q 'pointHitRadius: 14' webui/src/features/connections/useConnectionChart.ts \
  || fail "connection chart expanded hover target is missing"
grep -q 'function toggleLineSeries' webui/src/features/connections/useConnectionChart.ts \
  || fail "connection line-series visibility control is missing"
grep -q 'id="connDirectionChart"' webui/src/features/connections/ConnectionsView.vue \
  || fail "connection direction chart is missing"
grep -q 'id="connServiceChart"' webui/src/features/connections/ConnectionsView.vue \
  || fail "network-services chart is missing"
grep -q 'class="conn-table-pagination"' webui/src/features/connections/ConnectionsView.vue \
  || fail "connection table pagination is missing"
! grep -q 'Esta tela lista fluxos realmente observados' webui/src/features/connections/ConnectionsView.vue \
  || fail "development-only conntrack note is still visible"
grep -q 'grid-template-columns: 7px 68px minmax(4ch, max-content)' webui/src/features/connections/connections.css \
  || fail "network-service values are no longer aligned in their own column"
grep -q 'function toggleServiceSeries' webui/src/features/connections/useConnectionChart.ts \
  || fail "network-services doughnut visibility control is missing"
grep -q "key: 'icmp'" webui/src/features/connections/useConnectionChart.ts \
  || fail "ICMP transport series is missing"
grep -q "key: 'service_other'" webui/src/features/connections/useConnectionChart.ts \
  || fail "network-services fallback category is missing"
grep -q 'BLOQUEADO · DNS' webui/src/features/dns/DnsView.vue \
  || fail "DNS blocked-event tag is missing"
grep -q 'function allowDnsEvent' webui/src/features/dns/useDns.ts \
  || fail "DNS event allow action is missing"
grep -q "apiFetch('/api/blocklists?category=ip')" webui/src/features/blocklists/blocklists.api.ts \
  || fail "IP blocklists are not isolated by category"
grep -q 'IpBlocklistsPanel' webui/src/features/firewall/FirewallView.vue \
  || fail "IP blocklists are not embedded in Firewall"
! grep -q 'data-page=\"blocklists\"' webui/src/generated/layout/AppSidebar.vue \
  || fail "standalone Blocklists navigation is still present"
! grep -q 'BlocklistsView' webui/src/generated/DashboardApp.vue \
  || fail "standalone Blocklists page is still composed"
grep -q 'const eventPageSize = ref(10)' webui/src/features/dns/useDns.ts \
  || fail "DNS event pagination default is missing"
grep -q "{ value: 50, label: '50 por página' }" webui/src/features/dns/DnsView.vue \
  || fail "DNS event page-size choices are incomplete"
grep -q 'usePointStyle: true' webui/src/features/dashboard/useDashboardCharts.ts \
  || fail "dashboard tooltip point markers are missing"
grep -q 'usePointStyle: true' webui/src/features/connections/useConnectionChart.ts \
  || fail "connection tooltip point markers are missing"
grep -q 'class="dashboard-chart-legend' webui/src/features/dashboard/DashboardView.vue \
  || fail "dashboard chart legends are missing"
grep -q 'function toggleChartSeries' webui/src/features/dashboard/useDashboardCharts.ts \
  || fail "dashboard line-series visibility control is missing"
grep -q 'hitRadius: 14' webui/src/features/dashboard/useDashboardCharts.ts \
  || fail "dashboard chart expanded hover target is missing"
grep -q 'GET /api/dashboard/timeline' cmd/manager/main.go \
  || fail "authenticated dashboard timeline route is missing"
grep -R -q --include='*.go' 'InsertDashboardMetricSample' internal/store \
  || fail "dashboard metric history persistence is missing"
grep -R -q --include='*.go' 'num.rpz.action.nxdomain' cmd/netdaemon \
  || fail "Unbound RPZ action counters are not collected"
grep -q 'id="dashboard-chart-period"' webui/src/features/dashboard/DashboardView.vue \
  || fail "dashboard chart period selector is missing"
pass "connection analytics and pagination integration invariants"

grep -q 'GET /api/network/overview' cmd/manager/main.go \
  || fail "authenticated network overview route is missing"
grep -R -q --include='*.go' 'GetNetworkSnapshot' cmd/netdaemon \
  || fail "network state is not collected by the Net-Daemon"
grep -R -q --include='*.go' 'ReplaceManagedRoutes' cmd/netdaemon \
  || fail "managed IPv4/IPv6 routes are not wired into the Net-Daemon"
grep -q 'isUnicastNeighbor' internal/netlink/network.go \
  || fail "ARP/NDP multicast filtering is missing"
grep -q 'Description=SECENTRAL isolated DHCPv4 DHCPv6 and RA service' configs/systemd/secentral-dhcp.service \
  || fail "isolated DHCP service unit is missing"
grep -q '^StartLimitIntervalSec=60s$' configs/systemd/secentral-dhcp.service \
  || fail "DHCP restart storm protection is missing"
grep -q '^StartLimitBurst=3$' configs/systemd/secentral-dhcp.service \
  || fail "DHCP restart burst limit is missing"
grep -q '^CapabilityBoundingSet=.*CAP_DAC_OVERRIDE' configs/systemd/secentral-dhcp.service \
  || fail "DHCP startup cannot open the dedicated lease database before dropping privileges"
! grep -q '^AmbientCapabilities=.*CAP_DAC_OVERRIDE' configs/systemd/secentral-dhcp.service \
  || fail "DHCP DAC override must not survive as an ambient capability"
grep -q '/var/lib/secentral/dhcp/dnsmasq.leases rw,' installer/install.sh \
  || fail "dnsmasq AppArmor lease database allowance is missing"
grep -q '^configure_dnsmasq_apparmor$' installer/install.sh \
  || fail "dnsmasq AppArmor policy is not applied by the installer"
grep -q 'filename: /run/suricata/secentral-command.socket' internal/template/writer.go \
  || fail "managed Suricata control socket path is missing"
grep -q 'RuntimeDirectory=suricata' internal/suricata/manager.go \
  || fail "Suricata runtime socket directory is not managed by systemd"
grep -q 'suricatasc /run/suricata/secentral-command.socket' installer/install.sh \
  || fail "Suricata log rotation does not use the managed control socket"
grep -q 'port=0' internal/networking/dhcp.go \
  || fail "isolated DHCP backend may still expose DNS"
grep -q 'fmt.Fprintln(w, "user=dnsmasq")' internal/networking/dhcp.go \
  || fail "isolated DHCP backend does not pin dnsmasq to its dedicated lease owner"
grep -q "data-page=\"network\"" webui/src/features/network/NetworkNavItem.vue \
  || fail "unified Network navigation item is missing"
python3 - <<'PY' || fail "Security, VPN and Network navigation order is incorrect"
from pathlib import Path

sidebar = Path("webui/src/app/AppSidebar.vue").read_text()
registry = Path("webui/src/app/pageRegistry.ts").read_text()
required_groups = (
    "pages: ['dns', 'idsips', 'vpn']",
    "pages: ['network', 'system', 'tetragon', 'logs']",
)
if any(group not in sidebar for group in required_groups):
    raise SystemExit(1)
positions = [
    registry.find("  idsips: {"),
    registry.find("  vpn: {"),
    registry.find("  network: {"),
    registry.find("  system: {"),
    registry.find("  tetragon: {"),
    registry.find("  logs: {"),
]
if min(positions) < 0 or positions != sorted(positions):
    raise SystemExit(1)
PY
python3 - <<'PY' || fail "DHCP content order is incorrect"
from pathlib import Path

view = Path("webui/src/features/network/NetworkView.vue").read_text()
positions = [
    view.find("Dispositivos e leases"),
    view.find("Redes e pools DHCP"),
    view.find("Mapa das redes observadas"),
]
if min(positions) < 0 or positions != sorted(positions):
    raise SystemExit(1)
if "ROTEAMENTO DO HOST" in view:
    raise SystemExit(1)
PY
grep -q 'Multicast e grupos de protocolo são descartados automaticamente' webui/src/features/network/NetworkView.vue \
  || fail "device inventory does not explain multicast filtering"
grep -q 'input\[type=url\]' webui/src/generated/styles/dashboard.css \
  || fail "URL inputs are not covered by the global dark theme"
pass "network center, DHCP and form-theme integration invariants"

grep -q -- '--init-errors-fatal' internal/suricata/manager.go \
  || fail "Suricata configuration/rule validation is not strict"
grep -q 'MkdirTemp(parentDir, ".secentral-rules-")' internal/suricata/manager.go \
  || fail "Suricata rules are not staged outside the live rules directory"
grep -q '"classification.config"' internal/suricata/manager.go \
  || fail "Suricata classification metadata is not managed with the ruleset"
grep -q 'reference-config-file:' internal/template/writer.go \
  || fail "Suricata rule references are absent from the generated YAML"
grep -q -- '"--drop-conf", dropConfig' internal/suricata/manager.go \
  || fail "Suricata IPS action policy is not passed to suricata-update"
grep -q -- '"--disable-conf", disableConfig' internal/suricata/manager.go \
  || fail "Suricata incompatible distribution events are not filtered"
grep -q -- '--disable-conf "$SURICATA_DISABLE_CONF"' installer/install.sh \
  || fail "Suricata installer does not apply its compatibility rule policy"
grep -q 'verdict: yes' internal/template/writer.go \
  || fail "Suricata EVE alerts do not include the engine final verdict"
grep -q 'BlockingRuleCount' internal/model/suricata.go \
  || fail "Suricata blocking-rule telemetry is missing"
grep -q 'NFQSupported' internal/model/suricata.go \
  || fail "Suricata NFQUEUE capability telemetry is missing"
! grep -R -q --include='*.go' 'ReloadService(ctx, "suricata")' cmd/netdaemon \
  || fail "Suricata still uses the unreliable distro reload command"
grep -q "UiSwitch from '@/shared/ui/UiSwitch.vue'" webui/src/features/ids-ips/IdsIpsView.vue \
  || fail "IDS/IPS does not use the isolated switch component"
grep -q "UiSwitch from '@/shared/ui/UiSwitch.vue'" webui/src/features/dns/DnsView.vue \
  || fail "DNS blocklists do not use the isolated switch component"
grep -q "UiSwitch from '@/shared/ui/UiSwitch.vue'" webui/src/features/blocklists/IpBlocklistsPanel.vue \
  || fail "IP blocklists do not use the isolated switch component"
grep -q 'Managed Suricata YAML (\$SURICATA_CONFIG) and complete ruleset pass strict validation' scripts/doctor.sh \
  || fail "doctor does not validate the installed Suricata YAML/ruleset"
pass "Suricata configuration, rules and shared-switch integration invariants"

grep -q -- '-/etc/systemd/resolved.conf.d' configs/systemd/secentral-netdaemon.service \
  || fail "Net-Daemon systemd sandbox does not tolerate a missing systemd-resolved drop-in directory"
grep -q 'install -d -o root -g root -m 0755 /etc/systemd/resolved.conf.d' installer/install.sh \
  || fail "Installer does not prepare the systemd-resolved drop-in directory before starting Net-Daemon"
pass "Net-Daemon resolver namespace compatibility"

if command -v systemd-analyze >/dev/null 2>&1; then
  unit_tmp=$(mktemp -d)
  # systemd-analyze also verifies that ExecStart targets exist. Use /bin/true
  # in temporary copies so this remains a unit-syntax check rather than an
  # installation-state check on development and CI machines.
  sed -e 's#^ExecStart=/usr/local/bin/secentral-manager$#ExecStart=/bin/true#' \
      -e 's#^EnvironmentFile=#EnvironmentFile=-#' \
      configs/systemd/secentral-manager.service > "$unit_tmp/secentral-manager.service"
  sed -e 's#^ExecStart=/usr/local/bin/secentral-netdaemon$#ExecStart=/bin/true#' \
      -e 's#^EnvironmentFile=#EnvironmentFile=-#' \
      configs/systemd/secentral-netdaemon.service > "$unit_tmp/secentral-netdaemon.service"
  sed -e 's#^ExecStartPre=.*#ExecStartPre=/bin/true#' \
      -e 's#^ExecStart=.*#ExecStart=/bin/true#' \
      configs/systemd/secentral-dhcp.service > "$unit_tmp/secentral-dhcp.service"
  systemd-analyze verify "$unit_tmp/secentral-manager.service" \
      "$unit_tmp/secentral-netdaemon.service" "$unit_tmp/secentral-dhcp.service"
  rm -rf "$unit_tmp"
  pass "systemd unit syntax"
fi

if command -v python3 >/dev/null; then
  temp_js=$(mktemp --suffix=.js)
  trap 'rm -f "$temp_js"' EXIT
  python3 - "$temp_js" <<'PY'
from pathlib import Path
import re, sys
html = Path('webui/legacy/dashboard.html').read_text()
Path(sys.argv[1]).write_text('\n'.join(re.findall(r'<script[^>]*>(.*?)</script>', html, re.S)))
PY
  node --check "$temp_js"
  pass "dashboard JavaScript syntax"
else
  printf 'SKIP: python3 unavailable; legacy dashboard JavaScript not checked\n'
fi

if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  git diff --check
  pass "git whitespace checks"
fi

run_unbound=false
run_lists=false
run_frontend_behavior=false
for arg in "$@"; do
  case "$arg" in
    --unbound) run_unbound=true ;;
    --lists) run_lists=true ;;
    --frontend-behavior) run_frontend_behavior=true ;;
    *) fail "unknown verify option: $arg" ;;
  esac
done

if [ "$run_frontend_behavior" = true ]; then
  python3 scripts/check-phases1-6-closure.py
  node webui/tools/behavior/run-suite.mjs --require-browser
  pass "frontend functional behavior suite"
fi

if [ "$run_unbound" = true ]; then
  command -v unbound-checkconf >/dev/null || fail "unbound-checkconf is required for --unbound"
  rpz_cfg=$(mktemp)
  trap 'rm -f "$rpz_cfg"' EXIT
  cat > "$rpz_cfg" <<EOF
server:
    chroot: ""
    username: ""
    directory: "$(pwd)"
    module-config: "respip validator iterator"
rpz:
    name: "secentral.rpz"
    zonefile: "$(pwd)/configs/unbound/secentral.rpz"
EOF
  unbound-checkconf "$rpz_cfg"
  pass "Unbound accepts the RPZ configuration and seed zone"

  SECENTRAL_TEST_UNBOUND=1 go test -race -run TestUnboundDnstapIntegration ./internal/dnsobserver
  pass "real Unbound dnstap integration"
fi

if [ "$run_lists" = true ]; then
  SECENTRAL_TEST_BLOCKLISTS=1 go test -race -run TestRealBlocklistCompatibility ./internal/blocklist
  pass "live HaGeZi, OISD and uBlock list compatibility"
fi

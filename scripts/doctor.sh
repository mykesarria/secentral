#!/usr/bin/env bash
# Read-only SECENTRAL installation diagnostics for Ubuntu/Debian derivatives.
set -u

RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'; BLUE='\033[0;34m'; RESET='\033[0m'
PASS=0; WARN=0; FAIL=0
pass() { printf "${GREEN}PASS${RESET}  %s\n" "$*"; PASS=$((PASS+1)); }
warn() { printf "${YELLOW}WARN${RESET}  %s\n" "$*"; WARN=$((WARN+1)); }
fail() { printf "${RED}FAIL${RESET}  %s\n" "$*"; FAIL=$((FAIL+1)); }
section() { printf "\n${BLUE}== %s ==${RESET}\n" "$*"; }

DB_PATH=${SECENTRAL_DB_PATH:-/var/lib/secentral/secentral.db}
DNSTAP_SOCKET=${SECENTRAL_DNSTAP_SOCKET:-/run/secentral-dnstap/dnstap.sock}
RPZ_ZONE=${SECENTRAL_UNBOUND_RPZ_ZONE:-/var/lib/unbound/secentral/rpz/secentral.rpz}
RPZ_CONF=${SECENTRAL_UNBOUND_RPZ_CONF:-/etc/unbound/unbound.conf.d/secentral-rpz.conf}
IP_BLOCKLIST_STATE=${SECENTRAL_IP_BLOCKLIST_STATE:-/var/lib/secentral/blocklist/ip-cidrs.txt}
DHCP_CONFIG=${SECENTRAL_DHCP_CONFIG:-/etc/secentral/dnsmasq-dhcp.conf}
DHCP_LEASES=${SECENTRAL_DHCP_LEASES:-/var/lib/secentral/dhcp/dnsmasq.leases}
SURICATA_CONFIG=${SECENTRAL_SURICATA_CONFIG:-/etc/suricata/suricata-secentral.yaml}
SURICATA_RULES=${SECENTRAL_SURICATA_RULES:-/var/lib/suricata/rules}
PRIVILEGED_STATE_DIR=${SECENTRAL_PRIVILEGED_STATE_DIR:-/var/lib/secentral-privileged}
DAEMON_ENV=${SECENTRAL_DAEMON_ENV:-/etc/secentral/daemon.env}
WIREGUARD_CONFIG=${SECENTRAL_WIREGUARD_CONFIG:-/etc/wireguard/secentral-wg0.conf}
RESOLVER_IFACE=""
OPERATING_MODE=""
WAN_IFACE=""
LAN_IFACE=""
if [[ -r "$DAEMON_ENV" ]]; then
  resolver_mode=$(awk -F= '$1 == "SECENTRAL_MODE" { print $2 }' "$DAEMON_ENV" 2>/dev/null | tail -n1)
  OPERATING_MODE=$resolver_mode
  WAN_IFACE=$(awk -F= '$1 == "SECENTRAL_WAN_IFACE" { print $2 }' "$DAEMON_ENV" 2>/dev/null | tail -n1)
  LAN_IFACE=$(awk -F= '$1 == "SECENTRAL_LAN_IFACE" { print $2 }' "$DAEMON_ENV" 2>/dev/null | tail -n1)
  if [[ "$resolver_mode" == gateway ]]; then
    RESOLVER_IFACE=$WAN_IFACE
  else
    RESOLVER_IFACE=$(awk -F= '$1 == "SECENTRAL_IFACE" { print $2 }' "$DAEMON_ENV" 2>/dev/null | tail -n1)
  fi
fi
MANAGER_LISTEN=${SECENTRAL_LISTEN:-}
if [[ -z "$MANAGER_LISTEN" && -r /etc/secentral/manager.env ]]; then
  MANAGER_LISTEN=$(awk -F= '$1 == "SECENTRAL_LISTEN" { value=substr($0, index($0, "=")+1) } END { print value }' /etc/secentral/manager.env 2>/dev/null)
fi
MANAGER_LISTEN=${MANAGER_LISTEN:-127.0.0.1:1699}
MANAGER_PORT=${MANAGER_LISTEN##*:}
[[ "$MANAGER_PORT" =~ ^[0-9]+$ ]] || MANAGER_PORT=1699

section "Services"
for service in secentral-netdaemon secentral-manager; do
  if systemctl is-active --quiet "$service"; then
    pass "$service is active"
  else
    fail "$service is not active"
    systemctl --no-pager --full status "$service" 2>/dev/null | tail -n 8 || true
  fi
done

if curl -kfsS --max-time 3 https://127.0.0.1:${MANAGER_PORT}/ >/dev/null 2>&1; then
  pass "Manager HTTPS endpoint responds"
else
  fail "Manager HTTPS endpoint does not respond on 127.0.0.1:${MANAGER_PORT}"
fi

section "Privilege boundaries"
config_meta=$(stat -c '%U:%G %a' /etc/secentral 2>/dev/null || echo missing)
if [[ "$config_meta" == "root:secentral 750" ]]; then
  pass "/etc/secentral is root-owned and not replaceable by the Manager ($config_meta)"
else
  fail "/etc/secentral permissions are $config_meta; expected root:secentral 750"
fi
privileged_meta=$(stat -c '%U:%G %a' "$PRIVILEGED_STATE_DIR" 2>/dev/null || echo missing)
if [[ "$privileged_meta" == "root:root 700" ]]; then
  pass "Privileged state directory is isolated ($privileged_meta)"
else
  fail "Privileged state directory is $privileged_meta; expected root:root 700"
fi
if command -v getcap >/dev/null 2>&1 && [[ -z "$(getcap /usr/local/bin/secentral-netdaemon 2>/dev/null)" ]]; then
  pass "Net-Daemon has no executable file capabilities"
else
  fail "Net-Daemon carries unexpected file capabilities"
fi
if [[ -r /etc/secentral/manager.env ]] && grep -Eq '^SECENTRAL_INITIAL_ADMIN_PASSWORD=$' /etc/secentral/manager.env; then
  pass "One-time administrator bootstrap password is absent from manager.env"
else
  fail "manager.env still contains a reusable initial administrator password or is unreadable"
fi

section "Firewall desired and applied state"
if [[ -r "$DB_PATH" ]] && command -v sqlite3 >/dev/null 2>&1; then
  count=$(sqlite3 "$DB_PATH" 'SELECT COUNT(*) FROM firewall_rules;' 2>/dev/null || echo error)
  if [[ "$count" =~ ^[0-9]+$ ]] && (( count > 0 )); then
    pass "SQLite contains $count firewall rules"
  else
    fail "SQLite firewall_rules is unavailable or empty"
  fi
else
  fail "Database or sqlite3 unavailable: $DB_PATH"
fi

policy=$(nft list chain inet secentral input 2>/dev/null | sed -n 's/.*policy \(accept\|drop\).*/\1/p' | head -n1)
if [[ "$policy" == drop ]]; then
  pass "Runtime nftables input policy is drop"
else
  fail "Runtime nftables input policy is ${policy:-unknown}; expected drop"
fi

if [[ -S /run/secentral/fw-daemon.sock ]]; then
  pass "Netdaemon Unix socket exists"
else
  fail "Netdaemon Unix socket is missing"
fi

section "Conntrack"
acct=$(sysctl -n net.netfilter.nf_conntrack_acct 2>/dev/null || echo unavailable)
if [[ "$acct" == 1 ]]; then
  pass "Conntrack accounting is enabled"
else
  fail "Conntrack accounting is $acct; byte/packet counters will be zero"
fi

section "Network center"
if command -v ip >/dev/null 2>&1 && ip -details link show >/dev/null 2>&1; then
  interface_count=$(ip -o link show 2>/dev/null | wc -l)
  pass "Kernel interface inventory is readable ($interface_count interfaces)"
else
  fail "Kernel interface inventory is unavailable"
fi
if ip -4 route show table all >/dev/null 2>&1 && ip -6 route show table all >/dev/null 2>&1; then
  pass "IPv4 and IPv6 route tables are readable"
else
  fail "One or more kernel route families are unavailable"
fi
if [[ -r "$DB_PATH" ]] && command -v sqlite3 >/dev/null 2>&1; then
  managed_routes=$(sqlite3 "$DB_PATH" 'SELECT COUNT(*) FROM network_routes;' 2>/dev/null || echo error)
  if [[ "$managed_routes" =~ ^[0-9]+$ ]]; then
    pass "SQLite network configuration is available ($managed_routes managed routes)"
  else
    fail "SQLite network configuration tables are unavailable"
  fi
  multicast_devices=$(sqlite3 "$DB_PATH" "SELECT COUNT(*) FROM network_devices WHERE lower(mac) LIKE '01:00:5e:%' OR lower(mac) LIKE '33:33:%' OR (ipv4 <> '' AND CAST(substr(ipv4,1,instr(ipv4,'.')-1) AS INTEGER) BETWEEN 224 AND 239);" 2>/dev/null || echo error)
  if [[ "$multicast_devices" == 0 ]]; then
    pass "Device inventory contains no IPv4/MAC multicast pseudo-devices"
  elif [[ "$multicast_devices" =~ ^[0-9]+$ ]]; then
    warn "Device inventory still contains $multicast_devices legacy multicast rows; open Rede/DHCP to trigger cleanup"
  else
    fail "Could not validate the device inventory"
  fi
fi
if systemctl is-active --quiet secentral-dhcp 2>/dev/null; then
  if [[ -s "$DHCP_CONFIG" ]] && command -v dnsmasq >/dev/null 2>&1 && \
      dnsmasq --test --conf-file="$DHCP_CONFIG" >/dev/null 2>&1; then
    pass "Active DHCPv4/DHCPv6 configuration is valid"
  else
    fail "secentral-dhcp is active but its configuration is missing or invalid"
  fi
  if ss -lunp 2>/dev/null | grep -Eq '(^|[[:space:]])[^[:space:]]*:67[[:space:]]'; then
    pass "A DHCP server is listening on UDP/67"
  else
    fail "secentral-dhcp is active but UDP/67 is not listening"
  fi
  if [[ -e "$DHCP_LEASES" ]]; then
    pass "DHCP lease database exists: $DHCP_LEASES"
  else
    warn "DHCP is active but no lease database has been created yet"
  fi
else
  warn "secentral-dhcp is inactive (expected in Host mode or until enabled in Gateway mode)"
fi
if [[ -r /proc/net/nf_conntrack || -r /proc/net/ip_conntrack ]] || command -v conntrack >/dev/null 2>&1; then
  pass "Conntrack tooling/kernel interface is available"
else
  fail "Conntrack tooling/kernel interface is unavailable"
fi

section "IP threat-intelligence policy"
if [[ -e "$IP_BLOCKLIST_STATE" ]]; then
  ip_count=$(grep -Evc '^[[:space:]]*(#|$)' "$IP_BLOCKLIST_STATE" 2>/dev/null || true)
  ipv6_count=$(grep -Ev '^[[:space:]]*(#|$)' "$IP_BLOCKLIST_STATE" 2>/dev/null | grep -c ':' || true)
  ipv4_count=$((ip_count - ipv6_count))
  pass "Canonical IP blocklist snapshot exists ($ipv4_count IPv4, $ipv6_count IPv6)"
else
  warn "IP blocklist snapshot does not exist yet: $IP_BLOCKLIST_STATE"
  ip_count=0
  ipv4_count=0
  ipv6_count=0
fi
if nft list set inet secentral blocklist_ipv4 >/dev/null 2>&1; then
  pass "Runtime nftables set blocklist_ipv4 exists"
  if (( ipv4_count > 0 )); then
    if nft list set inet secentral blocklist_ipv4 2>/dev/null | grep -q 'elements = {'; then
      pass "Runtime IPv4 set contains elements for the persisted policy"
    else
      fail "Persisted policy has $ipv4_count IPv4 CIDRs but blocklist_ipv4 appears empty"
    fi
  fi
else
  fail "Runtime nftables set blocklist_ipv4 is missing"
fi
if nft list set inet secentral blocklist_ipv6 >/dev/null 2>&1; then
  pass "Runtime nftables set blocklist_ipv6 exists"
  if (( ipv6_count > 0 )); then
    if nft list set inet secentral blocklist_ipv6 2>/dev/null | grep -q 'elements = {'; then
      pass "Runtime IPv6 set contains elements for the persisted policy"
    else
      fail "Persisted policy has $ipv6_count IPv6 CIDRs but blocklist_ipv6 appears empty"
    fi
  fi
else
  fail "Runtime nftables set blocklist_ipv6 is missing"
fi
for chain in input output; do
  chain_rules=$(nft list chain inet secentral "$chain" 2>/dev/null || true)
  for set_name in blocklist_ipv4 blocklist_ipv6; do
    if grep -Fq "@$set_name" <<<"$chain_rules"; then
      pass "Chain $chain consults $set_name"
    else
      fail "Chain $chain does not consult $set_name"
    fi
  done
done
if nft list chain inet secentral forward >/dev/null 2>&1; then
  forward_rules=$(nft list chain inet secentral forward 2>/dev/null || true)
  for set_name in blocklist_ipv4 blocklist_ipv6; do
    if grep -Fq "@$set_name" <<<"$forward_rules"; then
      pass "Chain forward consults $set_name"
    else
      fail "Chain forward does not consult $set_name"
    fi
  done
fi
if [[ -e /etc/secentral/blocklist-ips.nft ]]; then
  warn "Obsolete executable IP blocklist fragment still exists and should be removed"
else
  pass "No obsolete /etc/secentral/blocklist-ips.nft fragment"
fi

section "Unbound files and configuration"
if command -v unbound-checkconf >/dev/null 2>&1; then
  if unbound-checkconf /etc/unbound/unbound.conf >/dev/null 2>&1; then
    pass "Unbound configuration is valid"
  else
    fail "Unbound configuration is invalid"
    unbound-checkconf /etc/unbound/unbound.conf 2>&1 | tail -n 8 || true
  fi
else
  warn "Unbound is not installed"
fi

for path in /var/lib/unbound/root.key "$RPZ_CONF" "$RPZ_ZONE"; do
  if [[ -s "$path" ]]; then
    pass "Required file exists: $path"
  else
    fail "Required file is missing or empty: $path"
  fi
done
if [[ -s "$RPZ_ZONE" ]] && grep -Fq '$ORIGIN secentral.rpz.' "$RPZ_ZONE"; then
  pass "RPZ zone has the expected origin"
else
  fail "RPZ zone origin is missing or invalid"
fi
if grep -Fq 'module-config: "respip validator iterator"' /etc/unbound/unbound.conf.d/secentral.conf 2>/dev/null; then
  pass "Unbound respip module is enabled for RPZ"
else
  fail "Unbound respip module configuration is missing"
fi
if grep -Fq 'zonefile: "/var/lib/unbound/secentral/rpz/secentral.rpz"' "$RPZ_CONF" 2>/dev/null; then
  pass "Unbound RPZ fragment points to the managed zone"
else
  fail "Unbound RPZ fragment does not point to the managed zone"
fi
if grep -Fq 'rpz-signal-nxdomain-ra: yes' "$RPZ_CONF" 2>/dev/null; then
  pass "RPZ NXDOMAIN responses carry the exact dnstap policy signal"
else
  warn "Exact RPZ dnstap signal is disabled (Unbound 1.15.0+ is required)"
fi

section "dnstap"
if [[ -S "$DNSTAP_SOCKET" ]]; then
  owner=$(stat -c '%U:%G %a' "$DNSTAP_SOCKET" 2>/dev/null || echo unknown)
  pass "dnstap socket exists ($owner)"
else
  fail "dnstap socket is missing: $DNSTAP_SOCKET"
fi
if id unbound >/dev/null 2>&1 && id -nG unbound | tr ' ' '\n' | grep -Fxq secentral-dnstap; then
  pass "Unbound belongs to secentral-dnstap"
else
  fail "Unbound does not belong to secentral-dnstap"
fi
if [[ -S "$DNSTAP_SOCKET" ]] && runuser -u unbound -- test -w "$DNSTAP_SOCKET" 2>/dev/null; then
  pass "Unbound Unix permissions allow dnstap access"
else
  fail "Unbound Unix permissions deny dnstap access"
fi
if journalctl -u unbound -n 100 --no-pager 2>/dev/null | grep -Eqi 'dnstap.*permission denied'; then
  fail "Unbound journal contains dnstap permission denied"
else
  pass "No recent dnstap permission denial in Unbound journal"
fi

section "Resolver ownership"
unbound_active=false
if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
  pass "systemd-resolved is active"
  if ss -lntup 2>/dev/null | grep -Eq '127\.0\.0\.53[^[:space:]]*:53[[:space:]]'; then
    pass "systemd-resolved stub is listening on 127.0.0.53"
  else
    warn "systemd-resolved is active but the 127.0.0.53 listener was not found"
  fi
else
  warn "systemd-resolved is not active (valid on Debian systems using another resolver manager)"
fi

if systemctl is-active --quiet unbound 2>/dev/null; then
  unbound_active=true
  pass "Unbound is active"
  if systemctl is-enabled --quiet unbound 2>/dev/null; then
    pass "Unbound is enabled for reboot persistence"
  else
    fail "Unbound is active but is not enabled for reboot persistence"
  fi
  if ss -lntup 2>/dev/null | grep -Eq '127\.0\.0\.1:53[[:space:]]'; then
    pass "Unbound listens on 127.0.0.1:53"
  else
    fail "Unbound is active but 127.0.0.1:53 is not listening"
  fi
  if dig @127.0.0.1 example.com A +time=4 +tries=1 +short 2>/dev/null | grep -q .; then
    pass "Unbound resolves an upstream query"
  else
    fail "Unbound does not resolve an upstream query"
  fi
  if systemctl is-active --quiet systemd-resolved 2>/dev/null && command -v resolvectl >/dev/null 2>&1; then
    resolver_dns=$(resolvectl dns 2>/dev/null || true)
    resolver_domains=$(resolvectl domain 2>/dev/null || true)
    if [[ -n "$RESOLVER_IFACE" ]] && grep -F "($RESOLVER_IFACE):" <<<"$resolver_dns" | grep -Eq '(^|[[:space:]])(127\.0\.0\.1|::1)([[:space:]]|$)' && \
        grep -F "($RESOLVER_IFACE):" <<<"$resolver_domains" | grep -Eq '(^|[[:space:]])~\.([[:space:]]|$)'; then
      pass "Resolver link $RESOLVER_IFACE routes all DNS through local Unbound"
    else
      fail "Resolver link ${RESOLVER_IFACE:-unknown} does not show local DNS plus route-all domain"
      resolvectl dns 2>/dev/null | tail -n 12 || true
      resolvectl domain 2>/dev/null | tail -n 12 || true
    fi
  fi
else
  warn "Unbound is inactive (expected until DNS protection is enabled in the dashboard)"
fi

if [[ -r "$DB_PATH" ]] && command -v sqlite3 >/dev/null 2>&1; then
  anti_bypass=$(sqlite3 "$DB_PATH" "SELECT value FROM config WHERE key='block_dns_bypass' LIMIT 1;" 2>/dev/null || true)
  anti_bypass=$(tr -d '"[:space:]' <<<"$anti_bypass" | tr '[:upper:]' '[:lower:]')
  if [[ "$anti_bypass" == true ]]; then
    if nft list chain inet secentral dns_redirect >/dev/null 2>&1 && \
        nft list chain inet secentral dns_forward >/dev/null 2>&1 && \
        nft list chain inet secentral dns_redirect 2>/dev/null | grep -q 'redirect to :53' && \
        nft list chain inet secentral dns_forward 2>/dev/null | grep -Eq 'dport 853.*(drop|reject)'; then
      pass "Configured DNS Anti-Bypass is active in nftables"
    else
      fail "DNS Anti-Bypass is configured but its nftables policy is incomplete"
    fi
  else
    warn "DNS Anti-Bypass is not enabled in persisted DNS settings"
  fi

  dot_lan=$(sqlite3 "$DB_PATH" "SELECT value FROM config WHERE key='dot_lan_enabled' LIMIT 1;" 2>/dev/null || true)
  dot_lan=$(tr -d '"[:space:]' <<<"$dot_lan" | tr '[:upper:]' '[:lower:]')
  dns_input_rules=$(nft list chain inet secentral dns_input 2>/dev/null || true)
  if [[ "$dot_lan" == true && "$OPERATING_MODE" == gateway && "$unbound_active" == true ]]; then
    protected_iface=$LAN_IFACE
    if [[ -n "$protected_iface" ]] && grep -Fq "iifname \"$protected_iface\"" <<<"$dns_input_rules" && \
        grep -Eq 'tcp dport 853.*accept' <<<"$dns_input_rules"; then
      pass "DoT LAN firewall permission is active on TCP/853 via $protected_iface"
    else
      fail "DoT LAN is active but TCP/853 is not restricted and open on the protected interface"
    fi
    if ss -lnt 2>/dev/null | grep -Eq '(^|[[:space:]])([^[:space:]]+:)?853[[:space:]]'; then
      pass "Unbound has a TCP/853 listener for DoT LAN"
    else
      fail "DoT LAN is active but Unbound has no TCP/853 listener"
    fi
  elif grep -Eq 'tcp dport 853.*accept' <<<"$dns_input_rules"; then
    fail "Managed TCP/853 permission remains open while DoT LAN or Unbound is inactive"
  elif [[ "$dot_lan" == true && "$OPERATING_MODE" != gateway ]]; then
    pass "DoT LAN is configured but remains closed outside Gateway mode"
  elif [[ "$dot_lan" == true ]]; then
    pass "DoT LAN is configured but TCP/853 remains closed while Unbound is inactive"
  else
    pass "DoT LAN is disabled and the managed TCP/853 permission is closed"
  fi
fi

section "WireGuard dynamic firewall"
if command -v wg >/dev/null 2>&1; then
  wireguard_active=false
  systemctl is-active --quiet wg-quick@secentral-wg0 2>/dev/null && wireguard_active=true
  listen_port=""
  if [[ -r "$WIREGUARD_CONFIG" ]]; then
    listen_port=$(awk -F= 'tolower($1) ~ /^[[:space:]]*listenport[[:space:]]*$/ { value=$2; gsub(/[[:space:]]/, "", value); print value; exit }' "$WIREGUARD_CONFIG" 2>/dev/null)
  fi
  vpn_input_rules=$(nft list chain inet secentral vpn_input 2>/dev/null || true)
  ingress_iface=$WAN_IFACE
  [[ "$OPERATING_MODE" == gateway ]] || ingress_iface=$RESOLVER_IFACE
  if [[ "$wireguard_active" == true ]]; then
    if [[ "$listen_port" =~ ^[0-9]+$ ]] && (( listen_port >= 1 && listen_port <= 65535 )) && \
        [[ -n "$ingress_iface" ]] && grep -Fq "iifname \"$ingress_iface\"" <<<"$vpn_input_rules" && \
        grep -Eq "udp dport ${listen_port}.*accept" <<<"$vpn_input_rules"; then
      pass "Active WireGuard opens only UDP/$listen_port on $ingress_iface"
    else
      fail "WireGuard is active but its managed UDP ingress permission is missing or inconsistent"
    fi
  elif grep -Eq 'udp dport [0-9]+.*accept' <<<"$vpn_input_rules"; then
    fail "WireGuard is inactive but a managed UDP ingress permission remains open"
  else
    pass "WireGuard is inactive and its managed UDP ingress permission is closed"
  fi
else
  warn "WireGuard tools are not installed"
fi

section "Suricata IDS/IPS"
if command -v suricata >/dev/null 2>&1; then
  suricata_version=$(suricata -V 2>/dev/null | head -n1 || true)
  pass "Suricata is installed (${suricata_version:-version unavailable})"
  if suricata --build-info 2>/dev/null | grep -Eqi 'NFQ(ueue)? support:[[:space:]]+(yes|enabled)'; then
    pass "Suricata build provides NFQUEUE support"
  else
    warn "Suricata build does not report NFQUEUE support; only IDS mode is available"
  fi
  if [[ -s "$SURICATA_CONFIG" ]]; then
    if suricata -T --init-errors-fatal -c "$SURICATA_CONFIG" >/tmp/secentral-doctor-suricata.log 2>&1; then
      pass "Managed Suricata YAML ($SURICATA_CONFIG) and complete ruleset pass strict validation"
    else
      fail "Managed Suricata YAML ($SURICATA_CONFIG) or ruleset failed strict validation"
      tail -n 16 /tmp/secentral-doctor-suricata.log 2>/dev/null || true
    fi
    rm -f /tmp/secentral-doctor-suricata.log
  else
    fail "Managed Suricata configuration is missing: $SURICATA_CONFIG"
  fi
  for artifact in suricata.rules local.rules classification.config reference.config; do
    if [[ -s "$SURICATA_RULES/$artifact" ]]; then
      pass "Suricata rule artifact exists: $artifact"
    else
      fail "Suricata rule artifact is missing or empty: $SURICATA_RULES/$artifact"
    fi
  done
  if [[ -s "$SURICATA_RULES/suricata.rules" ]]; then
    total_rules=$(grep -Eh '^(alert|drop|reject|rejectsrc|rejectdst|rejectboth|pass)[[:space:]]' "$SURICATA_RULES"/*.rules 2>/dev/null | wc -l)
    blocking_rules=$(grep -Eh '^(drop|reject|rejectsrc|rejectdst|rejectboth)[[:space:]]' "$SURICATA_RULES"/*.rules 2>/dev/null | wc -l)
    pass "Ruleset contains $total_rules active signatures ($blocking_rules drop/reject)"
  fi
  suricata_status=$(systemctl is-active suricata 2>/dev/null || true)
  case "$suricata_status" in
    active) pass "Suricata service is active" ;;
    inactive) warn "Suricata service is inactive (valid while protection is disabled)" ;;
    failed)
      fail "Suricata service is in failed state"
      journalctl -u suricata -n 16 --no-pager 2>/dev/null || true
      ;;
    *) warn "Suricata service state is ${suricata_status:-unknown}" ;;
  esac
  if [[ "$suricata_status" == active ]] && grep -Fq -- '-q 0' /etc/secentral/suricata.env 2>/dev/null; then
    if nft list ruleset 2>/dev/null | grep -Eq 'chain ips_(input|output|forward)' && \
        nft list ruleset 2>/dev/null | grep -Eq 'queue num 0.*bypass'; then
      pass "Active IPS has NFQUEUE 0 with nftables bypass"
    else
      fail "Suricata runs in IPS mode but NFQUEUE 0/bypass was not found in nftables"
    fi
  fi
else
  warn "Suricata is not installed"
fi

section "Recent service errors"
recent=$(journalctl -u secentral-manager -u secentral-netdaemon -u secentral-dhcp -u unbound -u suricata -p err --since '-30 min' --no-pager 2>/dev/null | tail -n 20 || true)
if [[ -n "$recent" && "$recent" != *"-- No entries --"* ]]; then
  warn "Recent errors found:"
  printf '%s\n' "$recent"
else
  pass "No recent error-level service messages"
fi

printf "\nResult: %d pass, %d warning, %d failure\n" "$PASS" "$WARN" "$FAIL"
(( FAIL == 0 ))

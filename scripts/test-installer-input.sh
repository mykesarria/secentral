#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=installer/lib/input.sh
. "${ROOT}/installer/lib/input.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }
assert_eq() { [[ "$1" == "$2" ]] || fail "expected '$2', got '$1'"; }
assert_rejects() { if "$@" >/dev/null 2>&1; then fail "unexpectedly accepted: $*"; fi; }

assert_eq "$(secentral_parse_menu_choice "" 1 2)" "1"
assert_eq "$(secentral_parse_menu_choice "2" 1 2)" "2"
assert_rejects secentral_parse_menu_choice "s" 1 2
assert_rejects secentral_parse_menu_choice "0" 1 2
assert_rejects secentral_parse_menu_choice "3" 1 2
assert_rejects secentral_parse_menu_choice "-1" 1 2

assert_eq "$(secentral_parse_yes_no "" yes)" "yes"
assert_eq "$(secentral_parse_yes_no "S" yes)" "yes"
assert_eq "$(secentral_parse_yes_no "sim" yes)" "yes"
assert_eq "$(secentral_parse_yes_no "n" yes)" "no"
assert_eq "$(secentral_parse_yes_no "N" yes)" "no"
assert_rejects secentral_parse_yes_no "1" yes
assert_rejects secentral_parse_yes_no "talvez" yes

secentral_valid_mode host || fail "host mode rejected"
secentral_valid_mode gateway || fail "gateway mode rejected"
assert_rejects secentral_valid_mode router

for preset in quad9-cf quad9 cloudflare custom; do
  secentral_valid_dns_preset "$preset" || fail "DNS preset rejected: $preset"
done
assert_rejects secentral_valid_dns_preset automatic

# Gateway provisioning input must fail closed before any interface state is changed.
secentral_valid_ipv4_cidr "192.168.10.1/24" || fail "valid LAN CIDR rejected"
secentral_valid_ipv4_cidr "203.0.113.10/29" || fail "valid WAN CIDR rejected"
assert_rejects secentral_valid_ipv4_cidr "192.168.10.999/24"
assert_rejects secentral_valid_ipv4_cidr "192.168.10.1/33"
assert_rejects secentral_valid_ipv4_cidr "192.168.10.0/24"
assert_rejects secentral_valid_ipv4_cidr "192.168.10.255/24"
secentral_valid_ipv4_cidr "192.0.2.0/31" || fail "RFC3021 /31 endpoint rejected"
secentral_valid_gateway_for_cidr "192.0.2.1" "192.0.2.0/31" || fail "RFC3021 /31 peer gateway rejected"
secentral_valid_gateway_for_cidr "203.0.113.9" "203.0.113.10/29" || fail "valid WAN gateway rejected"
assert_rejects secentral_valid_gateway_for_cidr "203.0.113.10" "203.0.113.10/29"
assert_rejects secentral_valid_gateway_for_cidr "203.0.114.1" "203.0.113.10/29"
secentral_valid_dhcp_pool "192.168.10.100" "192.168.10.200" "192.168.10.1/24" || fail "valid DHCP pool rejected"
assert_rejects secentral_valid_dhcp_pool "192.168.10.1" "192.168.10.200" "192.168.10.1/24"
assert_rejects secentral_valid_dhcp_pool "192.168.10.200" "192.168.10.100" "192.168.10.1/24"
assert_eq "$(secentral_normalize_ipv4_list "9.9.9.9, 1.1.1.1 9.9.9.9")" "9.9.9.9,1.1.1.1"
assert_eq "$(secentral_normalize_ipv4_list "192.168.10.1")" "192.168.10.1"
assert_eq "$(secentral_normalize_ipv4_list $'009.009.009.009\t1.1.1.1')" "9.9.9.9,1.1.1.1"
assert_rejects secentral_normalize_ipv4_list ""
assert_rejects secentral_normalize_ipv4_list "not-an-ip"
assert_rejects secentral_normalize_ipv4_list "0.0.0.0"
secentral_ipv4_cidrs_overlap "192.168.10.1/24" "192.168.10.254/25" || fail "overlapping networks not detected"
assert_rejects secentral_ipv4_cidrs_overlap "192.168.10.1/24" "192.168.11.1/24"
secentral_valid_management_access "wan-lan" || fail "WAN+LAN management policy rejected"
secentral_valid_management_access "lan" || fail "LAN management policy rejected"
assert_rejects secentral_valid_management_access "wan"


# Regression for installer/install.sh, which intentionally sets IFS to newline+tab.
# CIDR helpers and the pool parser must remain correct under that exact shell state.
(
  IFS=$'\n\t'
  secentral_valid_ipv4_cidr "192.168.10.1/24" || fail "valid CIDR rejected under installer IFS"
  assert_rejects secentral_valid_ipv4_cidr "192.168.10.0/24"
  secentral_valid_gateway_for_cidr "203.0.113.9" "203.0.113.10/29" || fail "gateway rejected under installer IFS"
  secentral_valid_dhcp_pool "192.168.10.20" "192.168.10.90" "192.168.10.100/24" || fail "valid pool rejected under installer IFS"
  assert_rejects secentral_valid_dhcp_pool "192.168.10.20" "192.168.10.200" "192.168.10.100/24"
  [[ "$(secentral_normalize_ipv4_list "9.9.9.9,1.1.1.1")" == "9.9.9.9,1.1.1.1" ]] || fail "DNS list parser broke under installer IFS"
  IFS=' ' read -r _pool_start _pool_end < <(secentral_suggest_dhcp_pool "192.168.10.1/24")
  [[ "$_pool_start" == "192.168.10.100" && "$_pool_end" == "192.168.10.200" ]] ||     fail "pool suggestion parser broke under installer IFS: ${_pool_start:-unset}-${_pool_end:-unset}"
)

# Exercise a realistic Gateway provisioning validation flow through the actual
# installer library, not only the isolated input helpers. This reproduces the
# global IFS that caused the original 192.168.10.1/24 arithmetic failure.
SECENTRAL_INSTALLER_LIBRARY_ONLY=1 bash -c '
  set -euo pipefail
  . "$1"
  [[ "$IFS" == $'"'"'\n\t'"'"' ]]
  WAN_IPV4_CIDR="203.0.113.10/29"
  WAN_GATEWAY="203.0.113.9"
  LAN_IPV4_CIDR="192.168.10.1/24"
  secentral_valid_ipv4_cidr "$WAN_IPV4_CIDR"
  secentral_valid_gateway_for_cidr "$WAN_GATEWAY" "$WAN_IPV4_CIDR"
  secentral_valid_ipv4_cidr "$LAN_IPV4_CIDR"
  ! secentral_ipv4_cidrs_overlap "$LAN_IPV4_CIDR" "$WAN_IPV4_CIDR"
  IFS=" " read -r LAN_DHCP_START LAN_DHCP_END < <(secentral_suggest_dhcp_pool "$LAN_IPV4_CIDR")
  secentral_valid_dhcp_pool "$LAN_DHCP_START" "$LAN_DHCP_END" "$LAN_IPV4_CIDR"
  [[ "$LAN_DHCP_START" == "192.168.10.100" && "$LAN_DHCP_END" == "192.168.10.200" ]]
' _ "${ROOT}/installer/install.sh" || fail "realistic Gateway validation flow failed under installer IFS"

# Library-only mode lets us validate the real parser helpers without executing
# any installer side effects.
SECENTRAL_INSTALLER_LIBRARY_ONLY=1 bash -c '. "$1"; show_installer_help >/dev/null' _ "${ROOT}/installer/install.sh" \
  || fail "installer library-only mode failed"

# Exercise the real prompt loops with the invalid examples reported during VM
# testing. They must consume the invalid answer and accept only the following
# valid response.
SECENTRAL_INSTALLER_LIBRARY_ONLY=1 bash -c '
  . "$1"
  prompt_menu_choice "" 1 2 <<< $'"'"'s\n1'"'"'
  [[ "$PROMPT_RESULT" == "1" ]]
' _ "${ROOT}/installer/install.sh" >/dev/null \
  || fail "menu prompt did not recover from invalid s input"
SECENTRAL_INSTALLER_LIBRARY_ONLY=1 bash -c '
  . "$1"
  prompt_yes_no "" yes <<< $'"'"'1\ns'"'"'
  [[ "$PROMPT_RESULT" == "yes" ]]
' _ "${ROOT}/installer/install.sh" >/dev/null \
  || fail "yes/no prompt did not recover from invalid numeric input"

# Unknown CLI flags and missing values must fail closed before any host change.
# The library-only gate is intentionally after function definitions but before
# parsing, so static markers below guard the real parser behavior.
grep -Fq 'error "Unknown option: $1"' "${ROOT}/installer/install.sh" || fail "unknown options are not rejected"
grep -Fq 'require_option_value "$1" "$#" "${2:-}"' "${ROOT}/installer/install.sh" || fail "CLI value guard missing"
grep -Fq 'WAN e LAN devem usar interfaces diferentes.' "${ROOT}/installer/install.sh" || fail "gateway duplicate-interface guard missing"
grep -Fq 'Opção inválida. Responda S ou N.' "${ROOT}/installer/install.sh" || fail "yes/no retry guard missing"

echo "PASS: installer interactive and CLI input validation rejects invalid choices instead of silently defaulting"

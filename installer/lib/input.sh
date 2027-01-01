#!/usr/bin/env bash
# Pure installer input validators. These functions do not prompt or mutate the
# system, which keeps the interactive wizard deterministic and testable.

secentral_parse_menu_choice() {
  local raw="$1" default_choice="$2" max_choice="$3" value
  value="${raw//[[:space:]]/}"
  [[ "$default_choice" =~ ^[1-9][0-9]*$ ]] || return 2
  [[ "$max_choice" =~ ^[1-9][0-9]*$ ]] || return 2
  (( default_choice <= max_choice )) || return 2
  [[ -n "$value" ]] || value="$default_choice"
  [[ "$value" =~ ^[1-9][0-9]*$ ]] || return 1
  (( value >= 1 && value <= max_choice )) || return 1
  printf '%s\n' "$value"
}

secentral_parse_yes_no() {
  local raw="$1" default_answer="$2" value
  value="${raw,,}"
  # Trim ordinary shell whitespace without invoking external commands.
  value="${value#"${value%%[![:space:]]*}"}"
  value="${value%"${value##*[![:space:]]}"}"
  case "$default_answer" in
    yes|no) ;;
    *) return 2 ;;
  esac
  if [[ -z "$value" ]]; then
    printf '%s\n' "$default_answer"
    return 0
  fi
  case "$value" in
    s|sim|y|yes) printf 'yes\n' ;;
    n|nao|não|no) printf 'no\n' ;;
    *) return 1 ;;
  esac
}

secentral_valid_mode() {
  [[ "$1" == "host" || "$1" == "gateway" ]]
}

secentral_valid_dns_preset() {
  case "$1" in
    quad9-cf|quad9|cloudflare|custom) return 0 ;;
    *) return 1 ;;
  esac
}

secentral_interface_exists() {
  local iface="$1"
  [[ -n "$iface" ]] || return 1
  ip link show dev "$iface" >/dev/null 2>&1
}

# IPv4 helpers used by the Gateway provisioning wizard. They deliberately use
# shell arithmetic only so validation works before any package installation.
secentral_valid_interface_name() {
  local value="$1"
  [[ -n "$value" && ${#value} -le 15 && "$value" =~ ^[A-Za-z0-9_.:-]+$ ]]
}

secentral_ipv4_to_int() {
  local value="$1" a b c d
  [[ "$value" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
  a=$((10#${BASH_REMATCH[1]})); b=$((10#${BASH_REMATCH[2]}))
  c=$((10#${BASH_REMATCH[3]})); d=$((10#${BASH_REMATCH[4]}))
  (( a <= 255 && b <= 255 && c <= 255 && d <= 255 )) || return 1
  printf '%u\n' $(( (a << 24) | (b << 16) | (c << 8) | d ))
}

secentral_int_to_ipv4() {
  local value="$1"
  [[ "$value" =~ ^[0-9]+$ ]] || return 1
  (( value >= 0 && value <= 4294967295 )) || return 1
  printf '%d.%d.%d.%d\n' \
    $(( (value >> 24) & 255 )) $(( (value >> 16) & 255 )) \
    $(( (value >> 8) & 255 )) $(( value & 255 ))
}

secentral_ipv4_cidr_values() {
  local cidr="$1" address prefix ip mask network broadcast
  [[ "$cidr" == */* ]] || return 1
  address="${cidr%/*}"; prefix="${cidr#*/}"
  [[ "$prefix" =~ ^[0-9]{1,2}$ ]] || return 1
  prefix=$((10#$prefix)); (( prefix >= 1 && prefix <= 32 )) || return 1
  ip="$(secentral_ipv4_to_int "$address")" || return 1
  if (( prefix == 32 )); then
    mask=4294967295
  else
    mask=$(( (4294967295 << (32-prefix)) & 4294967295 ))
  fi
  network=$(( ip & mask ))
  broadcast=$(( network | (4294967295 ^ mask) ))
  printf '%u %u %u %u %u\n' "$ip" "$prefix" "$mask" "$network" "$broadcast"
}

secentral_valid_ipv4_cidr() {
  local values ip prefix mask network broadcast
  values="$(secentral_ipv4_cidr_values "$1")" || return 1
  IFS=' ' read -r ip prefix mask network broadcast <<<"$values"
  (( ip != 0 && ip != 4294967295 )) || return 1
  # For ordinary broadcast subnets the interface address must be a host, not
  # the network/broadcast identifier. /31 keeps RFC 3021 point-to-point host
  # semantics; /32 is syntactically valid but cannot use an in-prefix gateway.
  if (( prefix <= 30 )); then
    (( ip != network && ip != broadcast )) || return 1
  fi
}

secentral_ipv4_netmask() {
  local values ip prefix mask network broadcast
  values="$(secentral_ipv4_cidr_values "$1")" || return 1
  IFS=' ' read -r ip prefix mask network broadcast <<<"$values"
  secentral_int_to_ipv4 "$mask"
}

secentral_ipv4_in_cidr() {
  local address="$1" cidr="$2" values ip prefix mask network broadcast candidate
  values="$(secentral_ipv4_cidr_values "$cidr")" || return 1
  IFS=' ' read -r ip prefix mask network broadcast <<<"$values"
  candidate="$(secentral_ipv4_to_int "$address")" || return 1
  (( (candidate & mask) == network ))
}

secentral_valid_gateway_for_cidr() {
  local gateway="$1" cidr="$2" values ip prefix mask network broadcast candidate
  values="$(secentral_ipv4_cidr_values "$cidr")" || return 1
  IFS=' ' read -r ip prefix mask network broadcast <<<"$values"
  candidate="$(secentral_ipv4_to_int "$gateway")" || return 1
  (( (candidate & mask) == network )) || return 1
  (( candidate != ip )) || return 1
  if (( prefix <= 30 )); then
    (( candidate != network && candidate != broadcast )) || return 1
  elif (( prefix == 31 )); then
    # RFC 3021: both addresses are usable peers.
    return 0
  else
    # A /32 requires an explicit on-link/point-to-point next-hop model that the
    # initial wizard does not expose yet.
    return 1
  fi
}

secentral_ipv4_cidrs_overlap() {
  local left="$1" right="$2" lv rv lip lp lm ln lb rip rp rm rn rb
  lv="$(secentral_ipv4_cidr_values "$left")" || return 2
  rv="$(secentral_ipv4_cidr_values "$right")" || return 2
  IFS=' ' read -r lip lp lm ln lb <<<"$lv"
  IFS=' ' read -r rip rp rm rn rb <<<"$rv"
  (( ln <= rb && rn <= lb ))
}

secentral_valid_dhcp_pool() {
  local start="$1" end="$2" cidr="$3" values ip prefix mask network broadcast si ei
  values="$(secentral_ipv4_cidr_values "$cidr")" || return 1
  IFS=' ' read -r ip prefix mask network broadcast <<<"$values"
  (( prefix <= 30 )) || return 1
  si="$(secentral_ipv4_to_int "$start")" || return 1
  ei="$(secentral_ipv4_to_int "$end")" || return 1
  (( si <= ei )) || return 1
  (( si > network && ei < broadcast )) || return 1
  (( (si & mask) == network && (ei & mask) == network )) || return 1
  # The interface/gateway address itself must never be leased.
  (( ip < si || ip > ei ))
}

# Normalize a comma/space-separated list of IPv4 addresses for DHCP option 6.
# The result is a canonical comma-separated list with duplicates removed.
secentral_normalize_ipv4_list() {
  local raw="$1" token value canonical result="" seen=","
  local -a tokens=()
  local IFS=$' ,\t\n\r'
  read -r -a tokens <<<"$raw"
  for token in "${tokens[@]}"; do
    [[ -n "$token" ]] || continue
    value="$(secentral_ipv4_to_int "$token")" || return 1
    (( value != 0 && value != 4294967295 )) || return 1
    canonical="$(secentral_int_to_ipv4 "$value")" || return 1
    case "$seen" in
      *",${canonical},"*) continue ;;
    esac
    seen="${seen}${canonical},"
    if [[ -n "$result" ]]; then result="${result},${canonical}"; else result="$canonical"; fi
  done
  [[ -n "$result" ]] || return 1
  printf '%s\n' "$result"
}

secentral_suggest_dhcp_pool() {
  local cidr="$1" values ip prefix mask network broadcast first last usable
  values="$(secentral_ipv4_cidr_values "$cidr")" || return 1
  IFS=' ' read -r ip prefix mask network broadcast <<<"$values"
  (( prefix <= 30 )) || return 1
  usable=$(( broadcast - network - 1 ))
  (( usable >= 4 )) || return 1
  if (( usable >= 220 )); then
    first=$(( network + 100 )); last=$(( network + 200 ))
  else
    first=$(( network + (usable / 4) ))
    last=$(( network + ((usable * 3) / 4) ))
    (( first <= network )) && first=$((network + 1))
    (( last >= broadcast )) && last=$((broadcast - 1))
  fi
  if (( ip >= first && ip <= last )); then
    if (( ip == first )); then first=$((first + 1)); else last=$((ip - 1)); fi
  fi
  (( first <= last )) || return 1
  printf '%s %s\n' "$(secentral_int_to_ipv4 "$first")" "$(secentral_int_to_ipv4 "$last")"
}

secentral_valid_management_access() {
  [[ "$1" == "lan" || "$1" == "wan-lan" ]]
}

secentral_valid_wan_address_mode() {
  [[ "$1" == "system" || "$1" == "static" ]]
}

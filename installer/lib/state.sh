# shellcheck shell=bash
# Record of the machine's state before SECENTRAL, read by uninstall.sh.
#
# The installer masks other firewalls, flushes their rules, rewrites
# /etc/nftables.conf and changes sysctl values. None of that can be undone
# later unless the previous values are written down before the first change.
#
# SECENTRAL_ROOT prefixes every path; it exists only for the isolated tests.

SECENTRAL_STATE_DIR="/var/lib/secentral-privileged/preinstall"

# Firewalls stopped and masked by the installer, plus the loader it replaces.
SECENTRAL_STATE_FIREWALLS=(
  nftables.service
  ufw.service
  firewalld.service
  netfilter-persistent.service
  iptables.service
  ip6tables.service
)

# Other units whose state the installer or the Net-Daemon changes. Sockets and
# timers come before the services they activate.
SECENTRAL_STATE_SERVICES=(
  systemd-resolved.service
  unbound.service
  unbound-resolvconf.service
  dnscrypt-proxy.socket
  dnscrypt-proxy.service
  suricata.service
  lynis.timer
  lynis.service
  chkrootkit.timer
  chkrootkit.service
)

# Every key written by configure_runtime_sysctls. Forwarding comes first: the
# kernel resets the per-interface parameters when it changes.
SECENTRAL_STATE_SYSCTLS=(
  net.ipv4.ip_forward
  net.ipv6.conf.all.forwarding
  net.ipv6.conf.default.forwarding
  net.ipv4.conf.all.rp_filter
  net.ipv4.conf.default.rp_filter
  net.ipv4.conf.all.accept_redirects
  net.ipv4.conf.default.accept_redirects
  net.ipv4.conf.all.secure_redirects
  net.ipv4.conf.default.secure_redirects
  net.ipv4.conf.all.send_redirects
  net.ipv4.conf.default.send_redirects
  net.ipv4.conf.all.accept_source_route
  net.ipv4.conf.default.accept_source_route
  net.ipv6.conf.all.accept_redirects
  net.ipv6.conf.default.accept_redirects
  net.ipv6.conf.all.accept_source_route
  net.ipv6.conf.default.accept_source_route
  net.ipv4.tcp_syncookies
  net.ipv4.icmp_echo_ignore_broadcasts
  net.ipv4.icmp_ignore_bogus_error_responses
  net.ipv4.conf.all.log_martians
  net.netfilter.nf_conntrack_acct
  net.core.rmem_max
  net.core.wmem_max
)

# Files that existed before and are overwritten in place.
SECENTRAL_STATE_FILES=(
  /etc/nftables.conf
  /etc/resolv.conf
  /etc/chkrootkit/chkrootkit.conf
  /etc/dnscrypt-proxy/dnscrypt-proxy.toml
  /var/lib/suricata/rules/local.rules
)

secentral_path_exists() { [[ -e "$1" || -L "$1" ]]; }

secentral_unit_enabled() {
  local state
  state="$(systemctl is-enabled "$1" 2>/dev/null | head -n1 || true)"
  printf '%s\n' "${state:-not-found}"
}

secentral_unit_active() {
  case "$(systemctl is-active "$1" 2>/dev/null | head -n1 || true)" in
    active|activating|reloading) echo active ;;
    *) echo inactive ;;
  esac
}

secentral_installed_packages() {
  # shellcheck disable=SC2016  # dpkg-query expands these, not the shell
  dpkg-query -W -f='${db:Status-Status}\t${Package}\n' 2>/dev/null \
    | awk '$1 == "installed" { print $2 }' | sort -u
}

secentral_is_installed() {
  local root="${SECENTRAL_ROOT:-}" path
  for path in /usr/local/bin/secentral-manager /usr/local/bin/secentral-netdaemon \
    /etc/systemd/system/secentral-manager.service /etc/systemd/system/secentral-netdaemon.service; do
    if secentral_path_exists "${root}${path}"; then return 0; fi
  done
  return 1
}

# Callers test the status, which turns errexit off in here: every step that
# matters reports its own failure.
_secentral_state_write() {
  local target="$1" root="${SECENTRAL_ROOT:-}" item value
  for item in "${SECENTRAL_STATE_FIREWALLS[@]}" "${SECENTRAL_STATE_SERVICES[@]}"; do
    printf '%s\t%s\t%s\n' "$item" "$(secentral_unit_enabled "$item")" "$(secentral_unit_active "$item")"
  done > "${target}/services.tsv" || return 1

  # A key can be missing (module not loaded yet); there is nothing to restore.
  for item in "${SECENTRAL_STATE_SYSCTLS[@]}"; do
    if value="$(sysctl -n "$item" 2>/dev/null)"; then printf '%s\t%s\n' "$item" "$value"; fi
  done > "${target}/sysctl.tsv" || return 1

  mkdir "${target}/files" || return 1
  for item in "${SECENTRAL_STATE_FILES[@]}"; do
    secentral_path_exists "${root}${item}" || continue
    mkdir -p "${target}/files$(dirname "$item")" \
      && cp -a --no-dereference "${root}${item}" "${target}/files${item}" || return 1
  done

  secentral_installed_packages > "${target}/packages.txt" || return 1
  if command -v nft >/dev/null 2>&1; then
    nft list ruleset > "${target}/nft-ruleset.txt" 2>/dev/null || true
  fi
  if [[ -d "${root}/var/lib/suricata" ]]; then
    stat -c '%u:%g' "${root}/var/lib/suricata" > "${target}/suricata-owner" || return 1
  fi
}

# Status: 0 recorded (or an earlier record kept), 1 failed, 3 SECENTRAL was
# already installed without a record, so its current state is not the original.
secentral_state_capture() {
  local root="${SECENTRAL_ROOT:-}" target parent stage
  target="${root}${SECENTRAL_STATE_DIR}"
  parent="$(dirname "$target")"

  # Once the installer has changed something, the first record is the only
  # true one: an upgrade or a retry must not replace it.
  if [[ -f "${target}/changes-started" ]]; then return 0; fi
  if secentral_is_installed; then return 3; fi

  install -d -m 0700 "$parent" || return 1
  stage="$(mktemp -d "${parent}/.preinstall.XXXXXX")" || return 1
  if ! _secentral_state_write "$stage"; then
    rm -rf "$stage"
    return 1
  fi
  rm -rf "$target" && mv "$stage" "$target"
}

# Called with the packages about to be installed, right before the first
# change. Upgrades add to the list.
secentral_state_mark_changes_started() {
  local target="${SECENTRAL_ROOT:-}${SECENTRAL_STATE_DIR}"
  [[ -d "$target" ]] || return 0
  touch "${target}/changes-started" \
    && printf '%s\n' "$@" | sort -u - "${target}/changes-started" -o "${target}/changes-started"
}

#!/usr/bin/env bash
# Behavior of the pre-install snapshot and of the uninstaller, exercised in a
# throwaway root directory with stand-ins for systemctl, nft, sysctl and the
# other system commands. Nothing outside the temporary directory is changed.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE_LIB="${ROOT}/installer/lib/state.sh"
UNINSTALL="${ROOT}/installer/uninstall.sh"

fail() { echo "FAIL: ${CASE:-setup}: $*" >&2; [[ -f "${OUT:-}" ]] && sed 's/^/    | /' "$OUT" >&2; exit 1; }
[[ -f "$STATE_LIB" ]] || fail "installer/lib/state.sh does not exist"
[[ -f "$UNINSTALL" ]] || fail "installer/uninstall.sh does not exist"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
BIN="${TMP}/bin"
mkdir -p "$BIN"

# ── Stand-ins ────────────────────────────────────────────────────────────────
cat > "${BIN}/systemctl" <<'EOF'
#!/usr/bin/env bash
# Unit state lives in $SIM/units/<unit>.{enabled,active}; a unit exists when
# its .enabled file does.
printf 'systemctl %s\n' "$*" >> "$SIM/calls"
args=(); now=false
for arg in "$@"; do
  case "$arg" in --now) now=true ;; -*) ;; *) args+=("$arg") ;; esac
done
verb="${args[0]}"; units=("${args[@]:1}"); rc=0
full() { case "$1" in *.service|*.socket|*.timer) echo "$1" ;; *) echo "$1.service" ;; esac; }
start() {
  if grep -qx "$1" "$SIM/fail-start" 2>/dev/null; then return 1; fi
  [[ "$(cat "$SIM/units/$1.enabled")" != masked ]] || return 1
  echo active > "$SIM/units/$1.active"
}
case "$verb" in daemon-reload|reset-failed) exit 0 ;; esac
for unit in "${units[@]}"; do
  unit="$(full "$unit")"; e="$SIM/units/$unit.enabled"; a="$SIM/units/$unit.active"
  if [[ ! -f "$e" ]]; then
    case "$verb" in
      is-enabled) echo not-found; rc=4 ;; is-active) echo inactive; rc=3 ;; *) rc=5 ;;
    esac
    continue
  fi
  case "$verb" in
    is-enabled) cat "$e"; grep -qx 'enabled\|static' "$e" || rc=1 ;;
    is-active) cat "$a"; grep -qx active "$a" || rc=3 ;;
    enable) grep -qx masked "$e" && rc=1 || echo enabled > "$e" ;;
    disable) grep -qx 'masked\|static' "$e" || echo disabled > "$e"
             if [[ "$now" == true ]]; then echo inactive > "$a"; fi ;;
    mask) echo masked > "$e" ;;
    unmask) if grep -qx masked "$e"; then echo disabled > "$e"; fi ;;
    start|restart|reload-or-restart) start "$unit" || rc=1 ;;
    reload|try-restart|kill) ;;
    stop) echo inactive > "$a"
          # The real unit flushes every table, including other programs' ones.
          if [[ "$unit" == nftables.service ]]; then : > "$SIM/tables"; fi ;;
    *) rc=1 ;;
  esac
done
exit "$rc"
EOF
cat > "${BIN}/nft" <<'EOF'
#!/usr/bin/env bash
printf 'nft %s\n' "$*" >> "$SIM/calls"
case "$*" in
  "list tables") cat "$SIM/tables" ;;
  "list ruleset") sed 's/$/ { }/' "$SIM/tables" ;;
  "delete table "*)
    table="$*"; table="${table#delete }"
    grep -qxF "$table" "$SIM/tables" || exit 1
    grep -vxF "$table" "$SIM/tables" > "$SIM/tables.new" || true
    mv "$SIM/tables.new" "$SIM/tables" ;;
  *) exit 1 ;;
esac
EOF
cat > "${BIN}/sysctl" <<'EOF'
#!/usr/bin/env bash
printf 'sysctl %s\n' "$*" >> "$SIM/calls"
while [[ "${1:-}" == -q ]]; do shift; done
case "$1" in
  -n) cat "$SIM/sysctl/$2" 2>/dev/null || exit 1 ;;
  -w) [[ -f "$SIM/sysctl/${2%%=*}" ]] || exit 1; printf '%s\n' "${2#*=}" > "$SIM/sysctl/${2%%=*}" ;;
  --system) ;;
  *) exit 1 ;;
esac
EOF
cat > "${BIN}/dpkg-query" <<'EOF'
#!/usr/bin/env bash
sed 's/^/installed\t/' "$SIM/packages"
EOF
for name in nmcli resolvectl apparmor_parser chown userdel groupdel gpasswd; do
  printf '#!/usr/bin/env bash\nprintf "%s %%s\\n" "$*" >> "$SIM/calls"\n' "$name" > "${BIN}/${name}"
done
cat > "${BIN}/getent" <<'EOF'
#!/usr/bin/env bash
case "$2" in secentral|secentral-dnstap|unbound) echo "$2:x:990:" ;; *) exit 2 ;; esac
EOF
chmod +x "${BIN}"/*
export PATH="${BIN}:${PATH}"

unit() { echo "$2" > "$SIM/units/$1.enabled"; echo "$3" > "$SIM/units/$1.active"; }
unit_is() {
  local got; got="$(cat "$SIM/units/$1.enabled")/$(cat "$SIM/units/$1.active")"
  [[ "$got" == "$2/$3" ]] || fail "$1 is ${got}, expected $2/$3"
}
put() { mkdir -p "$(dirname "$FS$1")"; rm -f "$FS$1"; printf '%s\n' "$2" > "$FS$1"; }
file_is() { [[ "$(cat "$FS$1" 2>/dev/null)" == "$2" ]] || fail "$1 holds '$(cat "$FS$1" 2>/dev/null)', expected '$2'"; }
gone() { [[ ! -e "$FS$1" && ! -L "$FS$1" ]] || fail "$1 was left behind"; }
kept() { [[ -e "$FS$1" ]] || fail "$1 should have been kept"; }
sysctl_is() { [[ "$(cat "$SIM/sysctl/$1")" == "$2" ]] || fail "sysctl $1 is $(cat "$SIM/sysctl/$1"), expected $2"; }
said() { grep -Fq -- "$1" "$OUT" || fail "message not shown: $1"; }
called() { grep -Fqx -- "$1" "$SIM/calls" || fail "command not run: $1"; }
not_called() { if grep -Eq -- "$1" "$SIM/calls"; then fail "forbidden command: $(grep -E -- "$1" "$SIM/calls" | head -1)"; fi; }

SNAP=/var/lib/secentral-privileged/preinstall
ORIGINAL_NFT='# regras do administrador'

# A desktop with UFW active, like the one the project is developed on.
new_machine() {
  CASE="$1"; FS="${TMP}/${1// /-}/root"; SIM="${TMP}/${1// /-}/sim"; OUT="${SIM}/out"
  mkdir -p "$FS" "$SIM/units" "$SIM/sysctl"; : > "$SIM/calls"; : > "$OUT"
  export SIM SECENTRAL_ROOT="$FS"
  put /etc/nftables.conf "$ORIGINAL_NFT"
  put /etc/resolv.conf 'nameserver 192.0.2.53'
  put /etc/apparmor.d/local/usr.sbin.unbound '# regra local'
  unit ufw.service enabled active
  unit nftables.service disabled inactive
  unit NetworkManager.service enabled active
  printf '%s\n' 'table ip filter' 'table ip nat' > "$SIM/tables"
  printf '%s\n' nftables ufw openssl > "$SIM/packages"
  local key
  while read -r key; do echo 0 > "$SIM/sysctl/$key"; done < <(. "$STATE_LIB"; printf '%s\n' "${SECENTRAL_STATE_SYSCTLS[@]}")
  echo 1 > "$SIM/sysctl/net.ipv4.ip_forward"
  echo 2 > "$SIM/sysctl/net.ipv4.conf.all.rp_filter"
  echo 212992 > "$SIM/sysctl/net.core.rmem_max"
}
capture() { ( set -euo pipefail; . "$STATE_LIB"; secentral_state_capture ) > "$OUT" 2>&1; }
mark() { ( set -euo pipefail; . "$STATE_LIB"; secentral_state_mark_changes_started "$@" ); }

# What installer/install.sh and the Net-Daemon leave on the machine.
install_secentral() {
  local key path
  mark nftables openssl unbound suricata
  put /usr/local/bin/secentral-manager bin; put /usr/local/bin/secentral-netdaemon bin
  put /usr/local/sbin/secentral-doctor bin; put /usr/local/sbin/secentral-uninstall bin
  put /usr/local/lib/secentral/state.sh lib
  for path in netdaemon manager dhcp; do put "/etc/systemd/system/secentral-${path}.service" unit; done
  unit secentral-netdaemon.service enabled active
  unit secentral-manager.service enabled active
  unit secentral-dhcp.service disabled inactive
  put /etc/sysctl.d/99-secentral.conf x; put /etc/sysctl.d/99-secentral-runtime.conf x
  for key in "$SIM"/sysctl/*; do echo 7 > "$key"; done
  put /etc/nftables.conf '# SECENTRAL static nftables loader.'
  unit ufw.service masked inactive
  # Active after the first reboot; stopping it would flush every table.
  unit nftables.service enabled active
  printf '%s\n' 'table inet secentral' 'table ip secentral_nat' 'table ip docker' > "$SIM/tables"
  printf '%s\n' nftables ufw openssl unbound suricata > "$SIM/packages"
  unit unbound.service enabled active
  unit suricata.service masked inactive
  put /etc/unbound/unbound.conf.d/secentral.conf x
  put /etc/unbound/unbound.conf.d/00-secentral-root-anchor.conf x
  put /etc/unbound/unbound.conf.d/do-administrador.conf x
  put /var/lib/unbound/secentral/rpz/secentral.rpz x
  put /etc/systemd/system/unbound.service.d/90-secentral-dnstap.conf x
  put /etc/systemd/system/suricata.service.d/secentral.conf x
  put /etc/suricata/suricata-secentral.yaml x
  put /var/lib/suricata/rules/local.rules '# SECENTRAL INFO'
  put /etc/logrotate.d/secentral-suricata x
  put /lib/systemd/system-sleep/secentral-sleep.sh x
  put /etc/systemd/system-sleep/secentral-sleep.sh x
  printf '# BEGIN SECENTRAL DNSTAP\n  x r,\n# END SECENTRAL DNSTAP\n' >> "$FS/etc/apparmor.d/local/usr.sbin.unbound"
  put /etc/apparmor.d/usr.sbin.unbound profile
  put /etc/NetworkManager/conf.d/90-secentral.conf x
  put /etc/NetworkManager/dispatcher.d/95-secentral x
  put /var/lib/secentral-privileged/resolver-mode networkmanager-static
  put /var/lib/secentral-privileged/resolv.conf.bak 'nameserver 198.51.100.7'
  put /etc/resolv.conf 'nameserver 127.0.0.1'
  put /etc/secentral/tls/server.key chave; put /etc/secentral/daemon.env 'SECENTRAL_IFACE=eth0'
  put /var/lib/secentral/secentral.db banco; put /var/log/secentral/manager.log log
  put /opt/secentral/toolchains/go/VERSION go; put /var/cache/secentral/npm/x x
}
uninstall() { local rc=0; bash "$UNINSTALL" "$@" > "$OUT" 2>&1 < /dev/null || rc=$?; return "$rc"; }
fingerprint() { ( cd "$1"; find . -printf '%p %y %l %s\n' | sort; find . -type f -exec sha256sum {} + | sort ); }

# ── Snapshot ─────────────────────────────────────────────────────────────────
case_snapshot_is_private_and_complete() {
  new_machine "snapshot is private and complete"
  capture || fail "capture failed"
  [[ "$(stat -c %a "$FS$SNAP")" == 700 ]] || fail "snapshot directory is readable by others"
  grep -Pq '^ufw.service\tenabled\tactive$' "$FS$SNAP/services.tsv" || fail "UFW state not recorded"
  grep -Pq '^net.ipv4.conf.all.rp_filter\t2$' "$FS$SNAP/sysctl.tsv" || fail "sysctl value not recorded"
  file_is "$SNAP/files/etc/nftables.conf" "$ORIGINAL_NFT"
  grep -Fq 'table ip nat' "$FS$SNAP/nft-ruleset.txt" || fail "active ruleset not recorded"
}

case_snapshot_survives_an_upgrade() {
  new_machine "snapshot survives an upgrade"
  capture; install_secentral
  capture || fail "second capture failed"
  file_is "$SNAP/files/etc/nftables.conf" "$ORIGINAL_NFT"
  grep -Pq '^ufw.service\tenabled\tactive$' "$FS$SNAP/services.tsv" || fail "upgrade replaced the original UFW state"
}

case_snapshot_is_renewed_when_the_first_attempt_changed_nothing() {
  new_machine "snapshot is renewed when the first attempt changed nothing"
  capture; unit ufw.service disabled inactive; capture
  grep -Pq '^ufw.service\tdisabled\tinactive$' "$FS$SNAP/services.tsv" || fail "stale snapshot kept"
}

case_existing_installation_is_not_recorded_as_the_original_state() {
  new_machine "existing installation is not recorded as the original state"
  put /usr/local/bin/secentral-netdaemon bin
  rc=0; capture || rc=$?
  [[ "$rc" == 3 ]] || fail "expected status 3, got $rc"
  gone "$SNAP"
}

case_snapshot_covers_every_sysctl_the_installer_sets() {
  CASE="snapshot covers every sysctl the installer sets"
  OUT=""
  mapfile -t set_keys < <(sed -n '/^configure_runtime_sysctls()/,/^}/p' "${ROOT}/installer/install.sh" | grep -oE '^net\.[a-z0-9_.]+' | sort -u)
  mapfile -t known_keys < <(. "$STATE_LIB"; printf '%s\n' "${SECENTRAL_STATE_SYSCTLS[@]}" | sort -u)
  (( ${#set_keys[@]} > 20 )) || fail "could not read the installer's sysctl list"
  [[ "${set_keys[*]}" == "${known_keys[*]}" ]] || fail "sysctl lists differ: $(comm -3 <(printf '%s\n' "${set_keys[@]}") <(printf '%s\n' "${known_keys[@]}") | xargs)"
}

case_installer_records_the_state_before_changing_the_machine() {
  CASE="installer records the state before changing the machine"
  line_of() { grep -nF -- "$1" "${ROOT}/installer/install.sh" | head -1 | cut -d: -f1; }
  capture_line="$(line_of 'secentral_state_capture ||')"; mark_line="$(line_of 'secentral_state_mark_changes_started "${PACKAGES[@]}"')"
  [[ -n "$capture_line" && "$capture_line" -lt "$(line_of '  apt-get update')" ]] || fail "capture must come before the first apt-get"
  [[ -n "$mark_line" && "$mark_line" -lt "$(line_of 'systemctl stop suricata 2>/dev/null')" ]] || fail "changes must be marked before services are touched"
  [[ "$mark_line" -gt "$(line_of 'PACKAGES=(')" ]] || fail "changes must be marked with the package list"
  grep -Fq '/usr/local/sbin/secentral-uninstall' "${ROOT}/installer/install.sh" || fail "uninstaller is not installed"
}

# ── Uninstall ────────────────────────────────────────────────────────────────
case_uninstall_restores_the_machine() {
  new_machine "uninstall restores the machine"
  capture; install_secentral
  uninstall --yes || fail "uninstall failed"
  unit_is ufw.service enabled active
  unit_is nftables.service disabled active
  unit_is unbound.service disabled inactive
  unit_is suricata.service disabled inactive
  unit_is secentral-netdaemon.service disabled inactive
  file_is /etc/nftables.conf "$ORIGINAL_NFT"
  file_is /etc/resolv.conf 'nameserver 198.51.100.7'
  file_is /etc/apparmor.d/local/usr.sbin.unbound '# regra local'
  sysctl_is net.ipv4.ip_forward 1
  sysctl_is net.ipv4.conf.all.rp_filter 2
  sysctl_is net.core.rmem_max 212992
  [[ "$(cat "$SIM/tables")" == 'table ip docker' ]] || fail "tables left: $(xargs < "$SIM/tables")"
  not_called 'systemctl (.* )?stop (.* )?nftables|flush ruleset|restart (docker|NetworkManager)'
  for path in /usr/local/bin/secentral-{manager,netdaemon} /usr/local/sbin/secentral-{doctor,uninstall} \
    /usr/local/lib/secentral /etc/systemd/system/secentral-{netdaemon,manager,dhcp}.service \
    /etc/sysctl.d/99-secentral.conf /etc/sysctl.d/99-secentral-runtime.conf \
    /etc/unbound/unbound.conf.d/secentral.conf /etc/unbound/unbound.conf.d/00-secentral-root-anchor.conf \
    /var/lib/unbound/secentral /etc/systemd/system/unbound.service.d /etc/systemd/system/suricata.service.d \
    /etc/suricata/suricata-secentral.yaml /etc/logrotate.d/secentral-suricata \
    /lib/systemd/system-sleep/secentral-sleep.sh /etc/systemd/system-sleep/secentral-sleep.sh \
    /etc/NetworkManager/conf.d/90-secentral.conf /etc/NetworkManager/dispatcher.d/95-secentral \
    /opt/secentral /var/cache/secentral; do gone "$path"; done
  kept /etc/unbound/unbound.conf.d/do-administrador.conf
  # Data is the user's: it stays unless --purge is given, and so does its owner.
  kept /etc/secentral/tls/server.key; kept /var/lib/secentral/secentral.db; kept /var/log/secentral/manager.log
  not_called '^userdel'
  called "chown -R root:root ${FS}/var/lib/suricata"
  said 'sudo apt-get remove suricata unbound'
  gone "$SNAP"; kept "${SNAP}.restored/services.tsv"

  CASE="second run has nothing to restore"
  before="$(fingerprint "$FS")"
  uninstall --yes || fail "second run failed"
  [[ "$before" == "$(fingerprint "$FS")" ]] || fail "second run changed files"
  unit_is ufw.service enabled active
}

case_reinstalling_records_a_new_state() {
  new_machine "reinstalling records a new state"
  capture; install_secentral; uninstall --yes
  unit ufw.service disabled inactive; capture
  grep -Pq '^ufw.service\tdisabled\tinactive$' "$FS$SNAP/services.tsv" || fail "old state reused after reinstall"
}

case_purge_removes_data_and_account() {
  new_machine "purge removes data and account"
  capture; install_secentral; uninstall --yes --purge || fail "purge failed"
  for path in /etc/secentral /var/lib/secentral /var/lib/secentral-privileged /var/log/secentral; do gone "$path"; done
  called 'userdel secentral'
  file_is /etc/resolv.conf 'nameserver 198.51.100.7'
  unit_is ufw.service enabled active
}

case_purge_after_a_normal_uninstall_removes_the_data_left() {
  new_machine "purge after a normal uninstall removes the data left"
  capture; install_secentral; uninstall --yes; uninstall --yes --purge || fail "late purge failed"
  for path in /etc/secentral /var/lib/secentral /var/lib/secentral-privileged /var/log/secentral; do gone "$path"; done
}

case_dry_run_changes_nothing() {
  new_machine "dry run changes nothing"
  capture; install_secentral; before="$(fingerprint "$FS")"; units="$(fingerprint "$SIM/units")"; : > "$SIM/calls"
  uninstall --dry-run --purge || fail "dry run failed"
  [[ "$before" == "$(fingerprint "$FS")" ]] || fail "dry run changed files"
  [[ "$units" == "$(fingerprint "$SIM/units")" ]] || fail "dry run changed services"
  not_called ' (stop|start|enable|disable|mask|unmask|restart|reload|daemon-reload|delete|-w)( |$)|^(userdel|groupdel|nmcli|chown)'
  said '[simulação] systemctl enable ufw.service'
  said '[simulação] nft delete table inet secentral'
  said '[simulação] userdel secentral'
}

case_needs_confirmation() {
  new_machine "needs confirmation"
  capture; install_secentral; before="$(fingerprint "$FS")"
  if uninstall; then fail "ran without confirmation"; fi
  [[ "$before" == "$(fingerprint "$FS")" ]] || fail "changed files without confirmation"
}

case_keeps_its_rules_when_the_previous_firewall_does_not_return() {
  new_machine "keeps its rules when the previous firewall does not return"
  capture; install_secentral; echo ufw.service > "$SIM/fail-start"
  if uninstall --yes; then fail "reported success"; fi
  grep -qx 'table inet secentral' "$SIM/tables" || fail "machine left without a firewall"
  kept /usr/local/bin/secentral-netdaemon; kept "$SNAP/services.tsv"
  unit_is secentral-netdaemon.service enabled active
  rm "$SIM/fail-start"; uninstall --yes || fail "could not resume after the fix"
  unit_is ufw.service enabled active; gone /usr/local/bin/secentral-netdaemon
}

case_warns_when_there_was_no_firewall_before() {
  new_machine "warns when there was no firewall before"
  unit ufw.service disabled inactive
  capture; install_secentral; uninstall --yes || fail "uninstall failed"
  unit_is ufw.service disabled inactive
  said 'sem firewall ativo'
}

case_restores_a_previously_active_nftables_service() {
  new_machine "restores a previously active nftables service"
  unit ufw.service disabled inactive; unit nftables.service enabled active
  capture; install_secentral; uninstall --yes || fail "uninstall failed"
  unit_is nftables.service enabled active
  file_is /etc/nftables.conf "$ORIGINAL_NFT"
}

case_releases_every_firewall_before_enabling_one() {
  # On Debian iptables.service is an alias of netfilter-persistent.service:
  # enabling the latter fails while the alias is still masked.
  new_machine "releases every firewall before enabling one"
  unit netfilter-persistent.service enabled active; unit iptables.service static active
  capture; install_secentral
  unit netfilter-persistent.service masked inactive; unit iptables.service masked inactive
  : > "$SIM/calls"; uninstall --yes || fail "uninstall failed"
  unit_is netfilter-persistent.service enabled active
  local last_unmask first_enable
  last_unmask="$(grep -nE 'unmask (ufw|iptables|netfilter)' "$SIM/calls" | tail -1 | cut -d: -f1)"
  first_enable="$(grep -n 'systemctl enable' "$SIM/calls" | head -1 | cut -d: -f1)"
  (( last_unmask < first_enable )) || fail "a firewall was enabled before all were unmasked"
}

case_keeps_a_service_the_administrator_had_masked() {
  new_machine "keeps a service the administrator had masked"
  unit ufw.service masked inactive
  capture; install_secentral; uninstall --yes || fail "uninstall failed"
  unit_is ufw.service masked inactive
}

case_keeps_an_nftables_conf_edited_after_the_installation() {
  new_machine "keeps an nftables.conf edited after the installation"
  capture; install_secentral; put /etc/nftables.conf '# editado depois'
  uninstall --yes || fail "uninstall failed"
  file_is /etc/nftables.conf '# editado depois'
  said '/etc/nftables.conf'
}

case_restores_a_resolv_conf_symlink() {
  new_machine "restores a resolv.conf symlink"
  rm "$FS/etc/resolv.conf"; ln -s ../run/systemd/resolve/stub-resolv.conf "$FS/etc/resolv.conf"
  capture; install_secentral; rm "$FS/var/lib/secentral-privileged/resolv.conf.bak"
  uninstall --yes || fail "uninstall failed"
  [[ "$(readlink "$FS/etc/resolv.conf")" == ../run/systemd/resolve/stub-resolv.conf ]] || fail "symlink not restored"
}

case_leaves_a_resolver_secentral_never_took_over() {
  new_machine "leaves a resolver SECENTRAL never took over"
  capture; install_secentral; rm "$FS"/var/lib/secentral-privileged/resolv*
  put /etc/resolv.conf 'nameserver 203.0.113.9'
  uninstall --yes || fail "uninstall failed"
  file_is /etc/resolv.conf 'nameserver 203.0.113.9'
}

case_refuses_an_installation_without_a_snapshot() {
  new_machine "refuses an installation without a snapshot"
  install_secentral; rm -rf "$FS$SNAP"; before="$(fingerprint "$FS")"
  if uninstall --yes; then fail "ran without a snapshot"; fi
  [[ "$before" == "$(fingerprint "$FS")" ]] || fail "changed files before refusing"
  said '--allow-missing-state'
  uninstall --yes --allow-missing-state || fail "explicit run failed"
  gone /usr/local/bin/secentral-netdaemon; gone /etc/nftables.conf
  unit_is ufw.service disabled inactive
  said 'sem firewall ativo'
}

case_refuses_when_dns_could_not_be_restored() {
  new_machine "refuses when DNS could not be restored"
  install_secentral; rm -rf "$FS$SNAP" "$FS/var/lib/secentral-privileged/resolv.conf.bak"; before="$(fingerprint "$FS")"
  if uninstall --yes --allow-missing-state; then fail "would strand the machine without DNS"; fi
  [[ "$before" == "$(fingerprint "$FS")" ]] || fail "changed files before refusing"
  said '/etc/resolv.conf'
}

case_rejects_unknown_options() {
  new_machine "rejects unknown options"
  if uninstall --purgar; then fail "unknown option accepted"; fi
}

# Each case has its own directory, so they can run side by side.
mapfile -t cases < <(declare -F | awk '$3 ~ /^case_/ { print $3 }')
(( ${#cases[@]} == 23 )) || fail "expected 23 cases, found ${#cases[@]}"
mkdir "${TMP}/results"
for name in "${cases[@]}"; do
  while (( $(jobs -rp | wc -l) >= 4 )); do wait -n || true; done
  # No `&&` or `||` here: either would turn errexit off inside the case.
  ( "$name"; touch "${TMP}/results/${name}.ok" ) > "${TMP}/results/${name}" 2>&1 &
done
wait
status=0
for name in "${cases[@]}"; do
  [[ -f "${TMP}/results/${name}.ok" ]] && continue
  echo "FAIL: ${name}" >&2; cat "${TMP}/results/${name}" >&2; status=1
done
(( status == 0 )) || exit 1

echo "PASS: pre-install snapshot and uninstaller restore services, firewall, sysctl and DNS in an isolated root"

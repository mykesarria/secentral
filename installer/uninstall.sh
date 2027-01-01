#!/usr/bin/env bash
# =============================================================================
# SECENTRAL — desinstalador
# =============================================================================
# Remove o SECENTRAL e devolve a máquina ao estado registrado antes da
# instalação (installer/lib/state.sh): firewall, sysctl, DNS e serviços.
#
# Ordem importante: o firewall anterior volta a funcionar antes de as regras do
# SECENTRAL saírem. Se ele não voltar, nada é removido.
# =============================================================================
set -uo pipefail
IFS=$'\n\t'

ROOT="${SECENTRAL_ROOT:-}"   # somente para os testes isolados
CONFIG_DIR="/etc/secentral"
DATA_DIR="/var/lib/secentral"
PRIVILEGED_DIR="/var/lib/secentral-privileged"
LOG_DIR="/var/log/secentral"

DRY_RUN=false
ASSUME_YES=false
PURGE=false
ALLOW_MISSING_STATE=false
FAILURES=()
NOTES=()

info() { echo "[INFO]  $*"; }
ok()   { echo "[OK]    $*"; }
warn() { echo "[AVISO] $*"; }
die()  { echo "[ERRO]  $*" >&2; exit 1; }
step() { printf '\n== %s\n' "$*"; }
note() { NOTES+=("$*"); }
failed() { FAILURES+=("$*"); warn "$*"; }

show_help() {
  cat <<'EOF'
Uso: sudo secentral-uninstall [opções]
     sudo bash installer/uninstall.sh [opções]

  --dry-run              Mostra o que seria feito, sem mudar nada
  --purge                Apaga também banco, chaves, certificados, logs e a
                         conta de sistema "secentral" (não há como desfazer)
  --yes                  Não pede confirmação
  --allow-missing-state  Continua mesmo sem o registro do estado anterior;
                         o firewall que existia antes terá de ser reativado à mão
  -h, --help             Mostra esta ajuda

Sem --purge, a configuração e os dados ficam em /etc/secentral,
/var/lib/secentral, /var/lib/secentral-privileged e /var/log/secentral.
Pacotes do sistema nunca são removidos: o comando para isso é mostrado no fim.
EOF
}

# Every change goes through here, so --dry-run cannot miss one. Callers may
# silence the command; descriptor 3 keeps the simulated line visible.
exec 3>&1
run() {
  if [[ "$DRY_RUN" == true ]]; then
    local IFS=' '
    echo "  [simulação] $*" >&3
    return 0
  fi
  "$@"
}

try() {
  local what="$1"; shift
  run "$@" >/dev/null 2>&1 || { failed "$what"; return 1; }
}

if_dry() { [[ "$DRY_RUN" == true ]]; }

remove() {
  local path
  for path in "$@"; do
    secentral_path_exists "${ROOT}${path}" || continue
    if if_dry; then echo "  [simulação] remover ${path}"; continue; fi
    rm -rf -- "${ROOT}${path}" || failed "Não foi possível remover ${path}"
  done
}

remove_empty_dir() {
  if ! if_dry && [[ -d "${ROOT}$1" ]]; then rmdir -- "${ROOT}$1" 2>/dev/null || true; fi
}

# ── Previous state ───────────────────────────────────────────────────────────

HAVE_STATE=false
STATE=""

unit_before() { # unit, column (2 enabled, 3 active)
  local value=""
  if [[ "$HAVE_STATE" == true ]]; then
    value="$(awk -F'\t' -v unit="$1" -v col="$2" '$1 == unit { print $col; exit }' "${STATE}/services.tsv")"
  fi
  if [[ -z "$value" ]]; then
    if [[ "$2" == 2 ]]; then value="not-found"; else value="inactive"; fi
  fi
  printf '%s\n' "$value"
}

saved_file() { [[ "$HAVE_STATE" == true ]] && secentral_path_exists "${STATE}/files$1"; }

had_active_firewall() {
  local unit
  for unit in "${SECENTRAL_STATE_FIREWALLS[@]}"; do
    if [[ "$(unit_before "$unit" 3)" == active ]]; then return 0; fi
  done
  return 1
}

systemctl_try() {
  local IFS=' '
  try "Falhou: systemctl $*" systemctl "$@"
}

# restore_unit UNIT START_VERB
restore_unit() {
  local unit="$1" start_verb="$2" enabled active now
  enabled="$(unit_before "$unit" 2)"
  active="$(unit_before "$unit" 3)"
  now="$(secentral_unit_enabled "$unit")"
  [[ "$now" != not-found ]] || return 0

  case "$enabled" in
    masked|masked-runtime)
      if [[ "$now" != masked* ]]; then systemctl_try mask "$unit" || return 1; fi
      return 0 ;;
  esac
  if [[ "$now" == masked* ]]; then
    systemctl_try unmask "$unit" || return 1
    if if_dry; then now=disabled; else now="$(secentral_unit_enabled "$unit")"; fi
  fi
  case "$enabled" in
    enabled) if [[ "$now" != enabled ]]; then systemctl_try enable "$unit" || return 1; fi ;;
    enabled-runtime) systemctl_try enable --runtime "$unit" || return 1 ;;
    disabled|not-found) if [[ "$now" == enabled ]]; then systemctl_try disable "$unit" || return 1; fi ;;
  esac

  if [[ "$active" == active ]]; then
    systemctl_try "$start_verb" "$unit" || return 1
    if ! if_dry && [[ "$(secentral_unit_active "$unit")" != active ]]; then
      failed "${unit} não ficou ativo"
      return 1
    fi
  elif [[ "$(secentral_unit_active "$unit")" == active ]]; then
    # Stopping nftables.service runs `nft flush ruleset`, which would also
    # erase the rules of the firewall just restored and those of Docker.
    if [[ "$unit" != nftables.service ]]; then systemctl_try stop "$unit" || return 1; fi
  fi
}

copy_saved() {
  local path="$1"
  if if_dry; then echo "  [simulação] restaurar ${path}"; return 0; fi
  rm -f -- "${ROOT}${path}" \
    && mkdir -p -- "$(dirname "${ROOT}${path}")" \
    && cp -a --no-dereference -- "${STATE}/files${path}" "${ROOT}${path}" \
    || { failed "Não foi possível restaurar ${path}"; return 1; }
}

# restore_file PATH MARKER keep|remove
# Only a file that still has SECENTRAL's content is replaced. The last argument
# says what to do when no earlier version is known.
restore_file() {
  local path="$1" marker="$2" without_copy="$3"
  secentral_path_exists "${ROOT}${path}" || return 0
  if ! grep -Fq -- "$marker" "${ROOT}${path}" 2>/dev/null; then
    if saved_file "$path" && cmp -s "${ROOT}${path}" "${STATE}/files${path}"; then return 0; fi
    note "${path} foi alterado depois da instalação e ficou como está."
    return 0
  fi
  if saved_file "$path"; then
    copy_saved "$path"
  elif [[ "$without_copy" == remove ]]; then
    remove "$path"
  fi
}

# ── DNS ──────────────────────────────────────────────────────────────────────

resolver_mode() { tr -d '[:space:]' < "${ROOT}${PRIVILEGED_DIR}/resolver-mode" 2>/dev/null || true; }
first_nameserver() { awk '$1 == "nameserver" { print $2; exit }' "${ROOT}/etc/resolv.conf" 2>/dev/null || true; }

resolver_needs_restore() {
  case "$(resolver_mode)" in
    static|networkmanager-static|resolved-replaced|resolved) return 0 ;;
    networkmanager|resolved-existing) return 1 ;;
  esac
  [[ "$(first_nameserver)" == 127.0.0.1 && "$(unit_before unbound.service 3)" != active ]]
}

# The Net-Daemon's copy is the most recent one, taken when it assumed the DNS.
resolver_source() {
  if secentral_path_exists "${ROOT}${PRIVILEGED_DIR}/resolv.conf.bak"; then
    printf '%s\n' "${ROOT}${PRIVILEGED_DIR}/resolv.conf.bak"
  elif saved_file /etc/resolv.conf; then
    printf '%s\n' "${STATE}/files/etc/resolv.conf"
  fi
}

restore_networkmanager_profile() {
  local state="${ROOT}${PRIVILEGED_DIR}/networkmanager-dns.json" fields=()
  [[ -f "$state" ]] || { failed "Perfil de DNS do NetworkManager não encontrado"; return 1; }
  mapfile -t fields < <(python3 -c '
import json, sys
state = json.load(open(sys.argv[1]))
for key in ("connection_uuid", "interface", "ipv4_dns", "ipv4_ignore_auto_dns"):
    print(state[key])' "$state" 2>/dev/null)
  (( ${#fields[@]} == 4 )) || { failed "Perfil de DNS do NetworkManager ilegível"; return 1; }
  try "Não foi possível restaurar o DNS do NetworkManager" \
    nmcli connection modify uuid "${fields[0]}" ipv4.dns "${fields[2]}" ipv4.ignore-auto-dns "${fields[3]}" || return 1
  run nmcli device reapply "${fields[1]}" >/dev/null 2>&1 || true
}

restore_dns() {
  local mode source="" had_nm_conf=false had_resolved_conf=false iface
  mode="$(resolver_mode)"
  if resolver_needs_restore; then source="$(resolver_source)"; fi
  if secentral_path_exists "${ROOT}/etc/NetworkManager/conf.d/90-secentral.conf"; then had_nm_conf=true; fi
  if secentral_path_exists "${ROOT}/etc/systemd/resolved.conf.d/90-secentral-unbound.conf"; then had_resolved_conf=true; fi

  # The dispatcher hook rewrites resolv.conf on network events: it goes first.
  remove /etc/NetworkManager/dispatcher.d/95-secentral \
    /etc/NetworkManager/conf.d/90-secentral.conf \
    /etc/systemd/resolved.conf.d/90-secentral-unbound.conf

  if [[ "$mode" == networkmanager ]]; then restore_networkmanager_profile || return 1; fi
  if [[ -n "$source" ]]; then
    if if_dry; then
      echo "  [simulação] restaurar /etc/resolv.conf"
    else
      rm -f -- "${ROOT}/etc/resolv.conf" \
        && cp -a --no-dereference -- "$source" "${ROOT}/etc/resolv.conf" \
        || { failed "Não foi possível restaurar /etc/resolv.conf"; return 1; }
    fi
  fi

  # Reload only: restarting NetworkManager would drop the connections.
  if [[ "$had_nm_conf" == true && "$(secentral_unit_active NetworkManager.service)" == active ]]; then
    systemctl_try reload NetworkManager.service
  fi
  if [[ "$had_resolved_conf" == true ]]; then
    for iface in $(sed -n 's/^SECENTRAL_\(WAN_\)\{0,1\}IFACE=//p' "${ROOT}${CONFIG_DIR}/daemon.env" 2>/dev/null | tr -d "\"'" | sort -u); do
      run resolvectl revert "$iface" >/dev/null 2>&1 || true
    done
    if [[ "$(secentral_unit_active systemd-resolved.service)" == active ]]; then
      systemctl_try restart systemd-resolved.service
    fi
  fi
  # From here on a second run must not overwrite the restored file.
  if (( ${#FAILURES[@]} == 0 )); then remove "${PRIVILEGED_DIR}/resolver-mode" "${PRIVILEGED_DIR}/resolv.conf.bak"; fi
}

# ── Steps ────────────────────────────────────────────────────────────────────

stop_secentral() {
  local unit
  for unit in secentral-dhcp secentral-manager secentral-netdaemon; do
    if [[ "$(secentral_unit_active "${unit}.service")" == active ]]; then systemctl_try stop "${unit}.service"; fi
  done
}

resume_secentral() {
  run systemctl start secentral-netdaemon.service >/dev/null 2>&1 || true
  run systemctl start secentral-manager.service >/dev/null 2>&1 || true
}

restore_firewall() {
  local unit
  restore_file /etc/nftables.conf 'SECENTRAL static nftables loader' remove
  # Release all of them first: on Debian iptables.service is an alias of
  # netfilter-persistent.service, which cannot be enabled while it is masked.
  for unit in "${SECENTRAL_STATE_FIREWALLS[@]}"; do
    if [[ "$(secentral_unit_enabled "$unit")" == masked* && "$(unit_before "$unit" 2)" != masked* ]]; then
      systemctl_try unmask "$unit" || true
    fi
  done
  for unit in "${SECENTRAL_STATE_FIREWALLS[@]}"; do
    if [[ "$unit" == nftables.service ]]; then
      restore_unit "$unit" reload-or-restart || true
    elif [[ "$(unit_before "$unit" 2)" != not-found ]]; then
      # An unknown unit, or one installed later, only needed the release.
      restore_unit "$unit" start || true
    fi
  done
  (( ${#FAILURES[@]} == 0 ))
}

remove_live_rules() {
  local table
  command -v nft >/dev/null 2>&1 || return 0
  while IFS= read -r table; do
    case "$table" in
      "table inet secentral"|"table ip secentral_nat")
        IFS=' ' read -r -a words <<<"$table"
        try "Não foi possível remover ${table}" nft delete "${words[@]}" ;;
    esac
  done < <(nft list tables 2>/dev/null)
}

restore_sysctls() {
  local key value
  remove /etc/sysctl.d/99-secentral.conf /etc/sysctl.d/99-secentral-runtime.conf
  if [[ "$HAVE_STATE" != true ]]; then
    run sysctl --system >/dev/null 2>&1 || true
    note "Os valores de sysctl só voltam ao padrão depois de reiniciar a máquina."
    return 0
  fi
  while IFS=$'\t' read -r key value; do
    if [[ "$(sysctl -n "$key" 2>/dev/null || true)" != "$value" ]]; then
      try "Não foi possível restaurar ${key}=${value}" sysctl -q -w "${key}=${value}"
    fi
  done < "${STATE}/sysctl.tsv"
}

remove_apparmor_block() { # profile, block name
  local local_profile="/etc/apparmor.d/local/$1"
  grep -Fqx "# BEGIN SECENTRAL $2" "${ROOT}${local_profile}" 2>/dev/null || return 0
  try "Não foi possível limpar ${local_profile}" \
    sed -i "/^# BEGIN SECENTRAL $2\$/,/^# END SECENTRAL $2\$/d" "${ROOT}${local_profile}" || return 0
  if [[ -f "${ROOT}/etc/apparmor.d/$1" ]] && command -v apparmor_parser >/dev/null 2>&1; then
    try "Não foi possível recarregar o perfil AppArmor $1" apparmor_parser -r -W -T "${ROOT}/etc/apparmor.d/$1"
  fi
}

restore_chkrootkit_config() {
  local path=/etc/chkrootkit/chkrootkit.conf
  saved_file "$path" && [[ -f "${ROOT}${path}" ]] || return 0
  cmp -s "${ROOT}${path}" "${STATE}/files${path}" && return 0
  # The installer changes only RUN_DAILY; any other difference is the user's.
  if cmp -s <(grep -v '^[[:space:]]*RUN_DAILY[[:space:]]*=' "${ROOT}${path}") \
    <(grep -v '^[[:space:]]*RUN_DAILY[[:space:]]*=' "${STATE}/files${path}"); then
    copy_saved "$path"
  else
    note "${path} foi alterado depois da instalação e ficou como está (RUN_DAILY=false)."
  fi
}

remove_files() {
  local unit dir owner=root:root
  for unit in secentral-dhcp secentral-manager secentral-netdaemon; do
    if [[ "$(secentral_unit_enabled "${unit}.service")" == enabled ]]; then systemctl_try disable "${unit}.service"; fi
  done
  if [[ -f "${ROOT}/etc/wireguard/secentral-wg0.conf" ]]; then
    try "Não foi possível parar a VPN do SECENTRAL" systemctl disable --now wg-quick@secentral-wg0.service
  fi

  remove /etc/systemd/system/secentral-{netdaemon,manager,dhcp}.service \
    /usr/local/bin/secentral-{manager,netdaemon} \
    /usr/local/sbin/secentral-doctor \
    /etc/unbound/unbound.conf.d/secentral{,-rpz,-forward,-features,-networks}.conf \
    /etc/unbound/unbound.conf.d/00-secentral-root-anchor.conf \
    /etc/unbound/tls/secentral-dot.{crt,key} \
    /var/lib/unbound/secentral \
    /etc/systemd/system/unbound.service.d/90-secentral-dnstap.conf \
    /etc/systemd/system/suricata.service.d/secentral.conf \
    /etc/systemd/system/dnscrypt-proxy.service.d/secentral.conf \
    /etc/systemd/system/dnscrypt-proxy.socket.d/secentral.conf \
    /etc/suricata/suricata-secentral.yaml \
    /etc/logrotate.d/secentral-suricata \
    /lib/systemd/system-sleep/secentral-sleep.sh \
    /etc/systemd/system-sleep/secentral-sleep.sh \
    /opt/secentral/toolchains \
    /var/cache/secentral
  for dir in /etc/systemd/system/{unbound.service,suricata.service,dnscrypt-proxy.service,dnscrypt-proxy.socket}.d \
    /etc/unbound/tls /opt/secentral; do remove_empty_dir "$dir"; done

  if compgen -G "${ROOT}/etc/tetragon/tetragon.tp.d/secentral-*.yaml" >/dev/null; then
    for dir in "${ROOT}"/etc/tetragon/tetragon.tp.d/secentral-*.yaml; do remove "${dir#"$ROOT"}"; done
    run systemctl try-restart tetragon.service >/dev/null 2>&1 || true
  fi

  remove_apparmor_block usr.sbin.unbound DNSTAP
  remove_apparmor_block usr.sbin.dnsmasq DHCP
  restore_chkrootkit_config
  restore_file /etc/dnscrypt-proxy/dnscrypt-proxy.toml 'SECENTRAL Managed dnscrypt-proxy configuration' keep
  restore_file /var/lib/suricata/rules/local.rules 'SECENTRAL INFO' remove
  if [[ -d "${ROOT}/var/lib/suricata" ]]; then
    if [[ "$HAVE_STATE" == true && -s "${STATE}/suricata-owner" ]]; then owner="$(<"${STATE}/suricata-owner")"; fi
    try "Não foi possível devolver o dono de /var/lib/suricata" chown -R "$owner" "${ROOT}/var/lib/suricata"
  fi
  systemctl_try daemon-reload
}

restore_services() {
  local unit
  for unit in "${SECENTRAL_STATE_SERVICES[@]}"; do
    # The installer never installs systemd-resolved: without a known state,
    # its current one is the system's own.
    if [[ "$unit" == systemd-resolved.service && "$(unit_before "$unit" 2)" == not-found ]]; then continue; fi
    case "$unit" in
      # Needs a restart to let go of SECENTRAL's configuration.
      unbound.service|suricata.service|dnscrypt-proxy.*) restore_unit "$unit" restart || true ;;
      *) restore_unit "$unit" start || true ;;
    esac
  done
}

remove_accounts() {
  if getent group secentral-dnstap >/dev/null 2>&1; then
    run gpasswd -d unbound secentral-dnstap >/dev/null 2>&1 || true
    try "Não foi possível remover o grupo secentral-dnstap" groupdel secentral-dnstap
  fi
  [[ "$PURGE" == true ]] || return 0
  if getent passwd secentral >/dev/null 2>&1; then
    try "Não foi possível remover a conta secentral" userdel secentral
  fi
  # userdel usually removes the group with the same name.
  if getent group secentral >/dev/null 2>&1; then run groupdel secentral >/dev/null 2>&1 || true; fi
}

purge_data() {
  remove "$CONFIG_DIR" "$DATA_DIR" "$LOG_DIR" /etc/wireguard/secentral-wg0.conf "$PRIVILEGED_DIR"
}

added_packages() {
  [[ "$HAVE_STATE" == true && -f "${STATE}/changes-started" ]] || return 0
  comm -12 <(comm -23 <(sort -u "${STATE}/changes-started") <(sort -u "${STATE}/packages.txt")) \
    <(secentral_installed_packages)
}

collect_notes() {
  local added unit
  mapfile -t added < <(added_packages)
  if (( ${#added[@]} > 0 )); then
    local IFS=' '
    note "Pacotes que a instalação acrescentou continuam instalados, parados. Para removê-los: sudo apt-get remove ${added[*]}"
    IFS=$'\n\t'
  fi
  if ! had_active_firewall; then
    if [[ "$HAVE_STATE" == true ]]; then
      note "A máquina fica sem firewall ativo, como estava antes da instalação."
    else
      note "A máquina fica sem firewall ativo: não há registro do anterior. Se usava o UFW, reative com: sudo systemctl enable --now ufw"
    fi
    if [[ "$HAVE_STATE" == true && -s "${STATE}/nft-ruleset.txt" ]]; then
      note "Havia regras nftables carregadas fora de um serviço; elas não são recarregadas."
      if [[ "$PURGE" != true ]]; then note "Cópia dessas regras: ${SECENTRAL_STATE_DIR}.restored/nft-ruleset.txt"; fi
    fi
  fi
  for unit in docker libvirtd; do
    if [[ "$(secentral_unit_active "${unit}.service")" == active ]]; then
      note "${unit} está ativo: se a rede dos contêineres ou VMs falhar, reinicie-o (sudo systemctl restart ${unit}) para ele recriar as próprias regras."
    fi
  done
  if grep -Eq '^SECENTRAL_MODE="?gateway' "${ROOT}${CONFIG_DIR}/daemon.env" 2>/dev/null; then
    note "No modo Gateway, endereços e VLANs criados na LAN somem ao reiniciar a máquina."
  fi
  if [[ "$PURGE" != true ]]; then
    note "Configuração, chaves e dados foram mantidos. Para apagá-los: sudo bash installer/uninstall.sh --purge"
  fi
}

confirm() {
  local answer
  [[ "$ASSUME_YES" == true || "$DRY_RUN" == true ]] && return 0
  [[ -t 0 ]] || die "Sem terminal para confirmar. Use --yes para continuar ou --dry-run para simular."
  echo
  if [[ "$PURGE" == true ]]; then
    warn "--purge apaga o banco, as chaves, os certificados e os logs do SECENTRAL. Não há como desfazer."
  fi
  read -r -p "Digite REMOVER para continuar: " answer
  [[ "$answer" == REMOVER ]] || die "Cancelado. Nada foi alterado."
}

print_notes() {
  local item
  (( ${#NOTES[@]} > 0 )) || return 0
  step "Atenção"
  for item in "${NOTES[@]}"; do echo "  - ${item}"; done
}

main() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --dry-run) DRY_RUN=true ;;
      --purge) PURGE=true ;;
      --yes) ASSUME_YES=true ;;
      --allow-missing-state) ALLOW_MISSING_STATE=true ;;
      -h|--help) show_help; exit 0 ;;
      *) die "Opção desconhecida: $1 (veja --help)" ;;
    esac
    shift
  done
  [[ -n "$ROOT" || $EUID -eq 0 ]] || die "Execute como root: sudo bash uninstall.sh"

  local script_dir lib
  script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  lib="${script_dir}/lib/state.sh"
  [[ -f "$lib" ]] || lib="/usr/local/lib/secentral/state.sh"
  # shellcheck source=installer/lib/state.sh
  . "$lib" || die "Biblioteca não encontrada: ${lib}"

  STATE="${ROOT}${SECENTRAL_STATE_DIR}"
  if [[ -f "${STATE}/services.tsv" && -f "${STATE}/changes-started" ]]; then HAVE_STATE=true; fi

  if [[ "$HAVE_STATE" != true ]] && ! secentral_is_installed; then
    if [[ "$PURGE" == true ]]; then
      confirm
      step "Apagando os dados que restaram"
      purge_data
      remove_accounts
      (( ${#FAILURES[@]} == 0 )) || exit 1
      ok "Dados do SECENTRAL removidos."
    else
      ok "O SECENTRAL não está instalado. Nada a fazer."
    fi
    exit 0
  fi
  if [[ "$HAVE_STATE" != true && "$ALLOW_MISSING_STATE" != true ]]; then
    die "Esta instalação não tem o registro do estado anterior, então o firewall, o sysctl e os serviços originais não podem ser restaurados. Para remover assim mesmo, use --allow-missing-state e reative o firewall anterior à mão."
  fi
  if resolver_needs_restore && [[ "$(first_nameserver)" == 127.0.0.1 && -z "$(resolver_source)" ]]; then
    die "O DNS aponta para o Unbound local e não há cópia do anterior: remover agora deixaria a máquina sem DNS. Coloque um servidor válido em /etc/resolv.conf e execute de novo."
  fi

  step "O que será feito"
  echo "  - Restaurar o firewall, o DNS, o sysctl e os serviços anteriores"
  echo "  - Remover programas, serviços e arquivos do SECENTRAL"
  if [[ "$PURGE" == true ]]; then echo "  - Apagar banco, chaves, certificados e logs"; fi
  if ! had_active_firewall; then warn "A máquina ficará sem firewall ativo depois da remoção."; fi
  confirm
  collect_notes

  step "Restaurando o firewall anterior"
  stop_secentral
  if ! restore_firewall; then
    resume_secentral
    die "O firewall anterior não voltou. As regras do SECENTRAL continuam ativas e nada foi removido. Corrija o problema acima e execute de novo."
  fi
  remove_live_rules

  step "Restaurando o DNS"
  if ! restore_dns; then
    die "O DNS anterior não foi restaurado. O Unbound continua ativo; corrija o problema acima e execute de novo."
  fi

  step "Restaurando sysctl"
  restore_sysctls
  step "Removendo arquivos do SECENTRAL"
  remove_files
  step "Restaurando os outros serviços"
  restore_services
  remove_accounts

  if (( ${#FAILURES[@]} > 0 )); then
    print_notes
    step "Terminou com ${#FAILURES[@]} falha(s)"
    printf '  - %s\n' "${FAILURES[@]}"
    echo "O registro do estado anterior e os dados foram mantidos: corrija e execute de novo."
    exit 1
  fi

  if [[ "$PURGE" == true ]]; then
    purge_data
  elif [[ "$HAVE_STATE" == true ]] && ! if_dry; then
    # A later installation must record the state again, not reuse this one.
    rm -rf -- "${STATE}.restored"
    mv -- "$STATE" "${STATE}.restored" || die "Não foi possível arquivar ${SECENTRAL_STATE_DIR}"
  fi
  remove /usr/local/lib/secentral /usr/local/sbin/secentral-uninstall

  print_notes
  echo
  if if_dry; then ok "Simulação concluída. Nada foi alterado."; else ok "SECENTRAL removido."; fi
}

# The whole file is parsed before this line runs, so the script can delete
# its own installed copy.
main "$@"
exit 0

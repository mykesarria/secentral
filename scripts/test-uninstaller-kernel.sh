#!/usr/bin/env bash
# Runs the installed uninstaller on its real paths, with the real nft and
# sysctl, inside unprivileged user, mount and network namespaces. System
# directories are overlays: writes land in a temporary directory, and the
# process has no privilege over the host in any case.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { echo "FAIL: $*" >&2; [[ -f "${OUT:-}" ]] && sed 's/^/    | /' "$OUT" >&2; exit 1; }

if [[ "${1:-}" != --inside ]]; then
  [[ $EUID -ne 0 ]] || fail "run as a regular user: the isolation relies on having no host privilege"
  TMP="$(mktemp -d)"
  # The overlay work directories are created with mode 000.
  trap 'chmod -R u+rwX "$TMP"; rm -rf "$TMP"' EXIT
  PATH="$PATH:/usr/sbin:/sbin" unshare -rmn bash "$0" --inside "$TMP"
  exit 0
fi

TMP="$2"; OUT="${TMP}/out"; LIB="${ROOT}/installer/lib/state.sh"
# Host directories keep an owner this namespace cannot act for; the ones written
# to must exist in the temporary layer.
mkdir -p "${TMP}"/layers/etc/upper/{sysctl.d,systemd/system} "${TMP}"/layers/usr/local/upper/{bin,sbin,lib}
for dir in /etc /usr/local /usr/lib /opt; do
  layer="${TMP}/layers${dir}"
  mkdir -p "${layer}/upper" "${layer}/work"
  mount -t overlay overlay -o "lowerdir=${dir},upperdir=${layer}/upper,workdir=${layer}/work,userxattr" "$dir"
done
# /var may hold mounts of its own (Docker), which an overlay cannot include.
mkdir "${TMP}/dpkg"
mount --bind /var/lib/dpkg "${TMP}/dpkg"
for dir in /var/lib /var/cache /var/log; do mount -t tmpfs tmpfs "$dir"; done
mkdir /var/lib/dpkg
mount --bind "${TMP}/dpkg" /var/lib/dpkg
ip link set lo up

# The service manager is the host's, out of reach by design: simulate it.
mkdir -p "${TMP}/bin" "${TMP}/units"
cat > "${TMP}/bin/systemctl" <<'STUB'
#!/usr/bin/env bash
verb="$1"; unit="${*: -1}"; f="$SIM/units/${unit%.service}"
case "$verb" in
  is-enabled) if [[ -f "$f" ]]; then cut -d' ' -f1 "$f"; else echo not-found; exit 4; fi ;;
  is-active) if [[ -f "$f" ]]; then cut -d' ' -f2 "$f"; else echo inactive; exit 3; fi ;;
  daemon-reload) ;;
  *)
    [[ -f "$f" ]] || exit 5
    read -r enabled active < "$f"
    case "$verb" in
      enable) enabled=enabled ;; disable) enabled=disabled ;; mask) enabled=masked ;; unmask) enabled=disabled ;;
      stop) active=inactive ;;
      start|restart|reload-or-restart)
        active=active
        if [[ "$unit" == nftables.service ]]; then nft -f /etc/nftables.conf || exit 1; fi ;;
    esac
    echo "$enabled $active" > "$f" ;;
esac
STUB
for name in nmcli resolvectl apparmor_parser; do printf '#!/bin/sh\nexit 0\n' > "${TMP}/bin/${name}"; done
chmod +x "${TMP}"/bin/*
export SIM="$TMP" PATH="${TMP}/bin:${PATH}"
unset SECENTRAL_ROOT
echo 'enabled active' > "${TMP}/units/nftables"

# Some host directories are unreadable here; that is not an error.
secentral_files() { { find /etc /usr/local /opt -name '*secentral*' 2>/dev/null || true; } | sort; }
# Without the counters and identifiers the kernel changes by itself.
network_sysctls() {
  { sysctl -a 2>/dev/null || true; } | grep -E '^net\.ipv[46]\.' \
    | grep -v '\.stable_secret\|_time\|gc_\|random\|uuid' | sort
}

# A machine whose firewall is a plain nftables.conf.
rm -f /etc/nftables.conf /etc/resolv.conf
cat > /etc/nftables.conf <<'NFT'
table inet administrador {
  chain input { type filter hook input priority 0; policy drop; iifname "lo" accept; }
}
NFT
echo 'nameserver 192.0.2.53' > /etc/resolv.conf
nft -f /etc/nftables.conf
sysctl -q -w net.ipv4.conf.all.rp_filter=2 net.ipv4.ip_forward=1
cp /etc/nftables.conf "${TMP}/nftables.original"
network_sysctls > "${TMP}/sysctl.before"
nft list ruleset > "${TMP}/rules.before"
secentral_files > "${TMP}/files.before"

bash -euo pipefail -c '. "$0"; secentral_state_capture; secentral_state_mark_changes_started nftables' "$LIB" \
  || fail "capture failed"

# The same commands the installer uses, taken from the installer itself.
# shellcheck disable=SC1090
( MODE=host; warn() { :; }; error() { echo "$*" >&2; exit 1; }; modprobe() { :; }
  . <(sed -n '/^configure_runtime_sysctls()/,/^}/p' "${ROOT}/installer/install.sh")
  configure_runtime_sysctls ) >/dev/null 2>&1
[[ "$(sysctl -n net.ipv4.ip_forward)" == 0 ]] || fail "test did not change the sysctl values"
install -m 755 "${ROOT}/installer/uninstall.sh" /usr/local/sbin/secentral-uninstall
install -d /usr/local/lib/secentral /etc/secentral /var/lib/secentral
install -m 644 "$LIB" /usr/local/lib/secentral/state.sh
touch /usr/local/bin/secentral-manager /usr/local/bin/secentral-netdaemon /var/lib/secentral/secentral.db
install -m 644 "${ROOT}"/configs/systemd/*.service /etc/systemd/system/
for unit in manager netdaemon; do echo 'enabled active' > "${TMP}/units/secentral-${unit}"; done
printf '# SECENTRAL static nftables loader.\ninclude "/var/lib/secentral-privileged/nftables-recovery.conf"\n' > /etc/nftables.conf
echo 'nameserver 127.0.0.1' > /etc/resolv.conf
echo static > /var/lib/secentral-privileged/resolver-mode
# Another program's table, such as Docker's, must survive the removal.
nft -f - <<'NFT'
flush ruleset
table inet secentral {
  chain input { type filter hook input priority 0; policy drop; }
}
table ip secentral_nat {
  chain post { type nat hook postrouting priority 100; }
}
table ip outro_programa {
  chain x { }
}
NFT

# The installed copy must work from any directory and remove itself.
cd /
secentral-uninstall --yes --purge > "$OUT" 2>&1 || fail "uninstall failed"

cmp -s /etc/nftables.conf "${TMP}/nftables.original" || fail "nftables.conf not restored"
[[ "$(cat /etc/resolv.conf)" == 'nameserver 192.0.2.53' ]] || fail "resolv.conf not restored"
nft list table ip outro_programa >/dev/null || fail "another program's table was erased"
nft delete table ip outro_programa
diff "${TMP}/rules.before" <(nft list ruleset) >&2 || fail "live ruleset differs from the original"
network_sysctls > "${TMP}/sysctl.after"
diff "${TMP}/sysctl.before" "${TMP}/sysctl.after" >&2 || fail "sysctl values differ from the original"
diff "${TMP}/files.before" <(secentral_files) >&2 || fail "files left behind"
for path in /var/lib/secentral /var/lib/secentral-privileged; do [[ ! -e "$path" ]] || fail "${path} left behind"; done

echo "PASS: uninstaller restores live nftables rules, sysctl values and files on its real paths, in isolated namespaces"

#!/usr/bin/env bash
# Installs the same packages as the installer and exercises them with the
# configuration SECENTRAL generates: Suricata capturing and blocking, nftables,
# Unbound, dnscrypt-proxy, dnsmasq, Lynis and chkrootkit.
#
# It installs packages and masks services. Run it only as root in a disposable,
# privileged container; the CI does so for each supported distribution.
# With --expect-unsupported, it only checks that the installer refuses.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

[[ "${SECENTRAL_DISPOSABLE_CONTAINER:-}" == 1 && $EUID -eq 0 ]] || {
  echo "Refusing to run: set SECENTRAL_DISPOSABLE_CONTAINER=1 as root in a disposable container" >&2
  exit 1
}

# Use the installer's own package list, with every component enabled.
INSTALL_UNBOUND=true INSTALL_SURICATA=true INSTALL_LYNIS=true
INSTALL_CHKROOTKIT=true INSTALL_WIREGUARD=true
eval "$(sed -n '/^PACKAGES=($/,/^debug "APT packages/p' installer/install.sh | sed '$d')"

preflight=$(SECENTRAL_INSTALLER_LIBRARY_ONLY=1 bash -c \
  'source installer/install.sh; require_available_packages "$@"' _ "${PACKAGES[@]}" 2>&1) && supported=true || supported=false
printf '%s\n' "$preflight"
if [[ "${1:-}" == --expect-unsupported ]]; then
  [[ "$supported" == false ]] || { echo "FAIL: this distribution was expected to be refused" >&2; exit 1; }
  echo "PASS: installer refuses this distribution before changing it"
  exit 0
fi
[[ "$supported" == true ]] || exit 1

export DEBIAN_FRONTEND=noninteractive
apt-get install -y --no-install-recommends "${PACKAGES[@]}" iputils-ping >/dev/null
dpkg-query -W -f '${Package} ${Version}\n' "${PACKAGES[@]}"
systemctl mask lynis.timer chkrootkit.timer chkrootkit.service
sed -i 's/^RUN_DAILY=.*/RUN_DAILY="false"/' /etc/chkrootkit/chkrootkit.conf

failures=0
check() {
  local name="$1"; shift
  echo "::group::$name"
  if "$@"; then echo "PASS: $name"; else echo "FAIL: $name"; failures=$((failures + 1)); fi
  echo "::endgroup::"
}

installer_suricata_yaml() {
  local directory=/tmp/secentral-suricata
  mkdir -p "$directory/log" /var/lib/suricata/rules
  touch /var/lib/suricata/rules/suricata.rules /var/lib/suricata/rules/local.rules
  cp /etc/suricata/classification.config /etc/suricata/reference.config /var/lib/suricata/rules/
  SURICATA_CONF="$directory/suricata.yaml" MONITOR_IFACE=lo LOG_DIR="$directory/log" \
    bash -c "$(sed -n '/cat > "\$SURICATA_CONF" << EOF/,/^EOF$/p' installer/install.sh)"
  suricata -T --init-errors-fatal -c "$directory/suricata.yaml"
}

unbound_seed() {
  cat > /tmp/secentral-unbound.conf <<EOF
server:
    chroot: ""
    username: ""
    directory: "$ROOT"
    module-config: "respip validator iterator"
rpz:
    name: "secentral.rpz"
    zonefile: "$ROOT/configs/unbound/secentral.rpz"
EOF
  unbound-checkconf /tmp/secentral-unbound.conf
}

kernel_policy() {
  go test -c -o /tmp/nftables.test ./internal/netlink
  (cd internal/netlink && unshare -n env SECENTRAL_TEST_NFTABLES=1 /tmp/nftables.test -test.run TestKernel)
}

export SECENTRAL_TEST_SYSTEM_PACKAGES=1
check "Suricata: installer configuration" installer_suricata_yaml
check "Suricata: IDS and IPS" go test -count=1 -v -run TestSystem ./internal/suricata
check "Unbound: RPZ seed" unbound_seed
check "Unbound and dnscrypt-proxy: generated configuration" go test -count=1 -v -run TestSystem ./internal/unboundconfig
check "Lynis and chkrootkit: real scans" go test -count=1 -v -run TestSystem ./cmd/netdaemon
check "nftables: generated policy" kernel_policy
check "dnsmasq and remaining unit tests" go test ./internal/networking ./internal/template ./internal/systemd
exit "$((failures > 0))"

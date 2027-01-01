#!/usr/bin/env bash
# Checks that the installer refuses distributions that lack a required package
# before changing the machine. apt-cache is replaced by a fixture.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/apt-cache" <<'SCRIPT'
#!/usr/bin/env bash
# usage: apt-cache policy PACKAGE
version=$(awk -v package="$2" '$1 == package {print $2}' "$FAKE_APT_VERSIONS")
[[ -n "$version" ]] || exit 0
printf '%s:\n  Installed: (none)\n  Candidate: %s\n' "$2" "$version"
SCRIPT
chmod 755 "$TMP/apt-cache"

export SECENTRAL_INSTALLER_LIBRARY_ONLY=1
export FAKE_APT_VERSIONS="$TMP/versions"
export PATH="$TMP:$PATH"
# shellcheck source=../installer/install.sh
source "$ROOT/installer/install.sh"

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

printf 'nftables 1.1.3-1\nsuricata 1:7.0.10-1+deb13u4\n' > "$FAKE_APT_VERSIONS"
(require_available_packages nftables suricata) >/dev/null 2>&1 \
  || fail "rejected a distribution that has every package"

printf 'nftables 1.0.6-2\nsuricata (none)\n' > "$FAKE_APT_VERSIONS"
if output=$( (require_available_packages nftables suricata dnscrypt-proxy) 2>&1); then
  fail "accepted a distribution without suricata and dnscrypt-proxy"
fi
[[ "$output" == *"suricata dnscrypt-proxy"* ]] || fail "missing packages are not named: $output"

printf 'suricata 1:6.0.4-3\n' > "$FAKE_APT_VERSIONS"
if output=$( (require_available_packages suricata) 2>&1); then
  fail "accepted Suricata 6"
fi
[[ "$output" == *"6.0.4"* ]] || fail "the rejected Suricata version is not shown: $output"

printf 'PASS: installer refuses distributions without the required packages\n'

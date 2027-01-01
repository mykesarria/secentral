#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
command -v systemd-analyze >/dev/null 2>&1 || {
  echo "FAIL: systemd-analyze is required to verify SECENTRAL units" >&2
  exit 1
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cp "${ROOT}"/configs/systemd/*.service "$TMP"/

# The source tree does not contain installed /usr/local binaries and the test
# runner may not have dnsmasq. Replace only executable/source paths in a
# temporary copy; every dependency, sandbox and unit directive remains exactly
# the same as the delivered units. The installer later verifies the exact
# installed units after binaries, environment files and TLS sources exist.
for unit in "$TMP"/*.service; do
  sed -i -E \
    -e 's#^ExecStartPre=.*#ExecStartPre=/bin/true#' \
    -e 's#^ExecStart=.*#ExecStart=/bin/true#' \
    -e 's#^EnvironmentFile=#EnvironmentFile=-#' \
    -e 's#^LoadCredential=([^:]+):.*#LoadCredential=\1:/etc/hosts#' \
    "$unit"
done

if ! SYSTEMD_PAGER=cat SYSTEMD_COLORS=0 TERM=dumb systemd-analyze verify \
  "$TMP/secentral-netdaemon.service" \
  "$TMP/secentral-manager.service" \
  "$TMP/secentral-dhcp.service" >"$TMP/verify.log" 2>&1; then
  cat "$TMP/verify.log" >&2
  echo "FAIL: systemd unit verification failed" >&2
  exit 1
fi

echo "PASS: systemd unit syntax, dependencies and sandbox directives validate"

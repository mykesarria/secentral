#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=installer/lib/preflight.sh
. "$ROOT/installer/lib/preflight.sh"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin"
cat > "$TMP/bin/ss" <<'EOS'
#!/usr/bin/env bash
case "${FAKE_SS_MODE:-free}" in
  free) exit 0 ;;
  manager) printf 'LISTEN 0 4096 0.0.0.0:1699 0.0.0.0:* users:(("secentral-manager",pid=10,fd=3))\n' ;;
  conflict) printf 'LISTEN 0 4096 0.0.0.0:1699 0.0.0.0:* users:(("linuxfw",pid=20,fd=3))\n' ;;
  ssh)
    printf 'LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=30,fd=3))\n'
    printf 'LISTEN 0 128 [::]:2222 [::]:* users:(("sshd",pid=30,fd=4))\n'
    printf 'LISTEN 0 128 127.0.0.1:2200 0.0.0.0:* users:(("sshd",pid=31,fd=3))\n'
    ;;
  *) exit 2 ;;
esac
EOS
chmod +x "$TMP/bin/ss"
PATH="$TMP/bin:$PATH"
export PATH

FAKE_SS_MODE=free check_manager_port_available '0.0.0.0:1699' >/dev/null
FAKE_SS_MODE=manager check_manager_port_available '0.0.0.0:1699' >/dev/null

set +e
message=$(FAKE_SS_MODE=conflict check_manager_port_available '0.0.0.0:1699')
status=$?
set -e
[[ $status -ne 0 ]]
grep -q 'linuxfw' <<<"$message"
grep -q '1699' <<<"$message"

set +e
check_manager_port_available 'invalid' >/dev/null
status=$?
set -e
[[ $status -ne 0 ]]

printf 'PASS: installer management-port preflight\n'

# No sshd is a valid preflight state and must not trip `set -euo pipefail`.
[[ -z "$(FAKE_SS_MODE=free secentral_detect_ssh_ports)" ]]
[[ "$(FAKE_SS_MODE=ssh secentral_detect_ssh_ports)" == $'2222\n2200' ]]

printf 'PASS: installer SSH-port detection tolerates no active sshd\n'

LEGACY_ENV="$TMP/legacy-manager.env"
CUSTOM_ENV="$TMP/custom-manager.env"
QUOTED_ENV="$TMP/quoted-manager.env"
printf 'SECENTRAL_LISTEN=0.0.0.0:8080\n' > "$LEGACY_ENV"
printf 'SECENTRAL_LISTEN=0.0.0.0:7443\n' > "$CUSTOM_ENV"
printf 'SECENTRAL_LISTEN="0.0.0.0:7444"\n' > "$QUOTED_ENV"
[[ "$(resolve_manager_listen_addr "$LEGACY_ENV" '0.0.0.0:1699' '0.0.0.0:8080')" == '0.0.0.0:1699' ]]
[[ "$(resolve_manager_listen_addr "$CUSTOM_ENV" '0.0.0.0:1699' '0.0.0.0:8080')" == '0.0.0.0:7443' ]]
[[ "$(resolve_manager_listen_addr "$QUOTED_ENV" '0.0.0.0:1699' '0.0.0.0:8080')" == '0.0.0.0:7444' ]]
[[ "$(resolve_manager_listen_addr "$TMP/missing.env" '0.0.0.0:1699' '0.0.0.0:8080')" == '0.0.0.0:1699' ]]

printf 'PASS: installer management-listener default migration\n'


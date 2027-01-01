#!/usr/bin/env bash
# Plants one problem at a time in a throwaway repository and requires
# check-publication.py to report it, and to accept a clean tree.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
git -C "$WORK" init -q

check() { python3 "$ROOT/scripts/check-publication.py" "$WORK"; }

reset_tree() {
  find "$WORK" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
  printf 'Servidor 203.0.113.10, LAN 192.168.50.1, DNS 9.9.9.9\n' > "$WORK/README.md"
}

expect_rejected() { # description, file, content
  reset_tree
  mkdir -p "$(dirname -- "$WORK/$2")"
  printf '%s\n' "$3" > "$WORK/$2"
  if output=$(check 2>&1); then
    echo "FAIL: accepted $1" >&2; exit 1
  fi
  grep -qF -- "$2" <<< "$output" || { echo "FAIL: $1 did not name $2: $output" >&2; exit 1; }
  ! grep -qF -- 'S3GREDO' <<< "$output" || { echo "FAIL: $1 printed the secret" >&2; exit 1; }
}

reset_tree
check >/dev/null || { echo "FAIL: clean tree rejected" >&2; exit 1; }

# The markers are assembled here so this file does not trip the check itself.
dashes='-----'
expect_rejected 'private key'      'docs/a.txt'      "${dashes}BEGIN PRIVATE KEY${dashes} S3GREDO"
expect_rejected 'GitHub token'     'src/a.go'        "ghp""_S3GREDO$(printf 'a%.0s' {1..36})"
expect_rejected 'WireGuard key'    'configs/wg.conf' "PrivateKey"" = S3GREDO$(printf 'a%.0s' {1..36})="
expect_rejected 'env secret'       'notes.txt'       "SECENTRAL_JWT_SECRET""=S3GREDO0123456789abcdef"
expect_rejected 'home path'        'docs/b.md'       "/ho""me/fulano/projeto"
expect_rejected 'public address'   'docs/c.md'       "WAN 191.""0.2.77"
expect_rejected 'key file'         'tls/server.key'  'x'
expect_rejected 'database file'    'data/app.db'     'x'

# Names only the maintainer knows live in an ignored local file.
reset_tree
printf '.private-terms\n' > "$WORK/.gitignore"
printf 'Empresa-Exemplo\n' > "$WORK/.private-terms"
printf 'Servidor da empresa-exemplo\n' > "$WORK/notes.md"
! check >/dev/null 2>&1 || { echo "FAIL: accepted a private term" >&2; exit 1; }

# Ignored files never reach the repository, so they are not reported.
reset_tree
printf 'server.key\n' > "$WORK/.gitignore"
echo x > "$WORK/server.key"
check >/dev/null || { echo "FAIL: reported an ignored file" >&2; exit 1; }

echo "PASS: publication check reports secrets, personal paths, public addresses and private files"

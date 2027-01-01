#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=installer/lib/tls.sh
. "${ROOT}/installer/lib/tls.sh"

fail() { echo "FAIL: $*" >&2; exit 1; }
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

make_pair() {
  local prefix="$1" cn="$2"
  openssl req -x509 -newkey rsa:2048 -sha256 -noenc -days 2 \
    -keyout "${TMP}/${prefix}.key" -out "${TMP}/${prefix}.crt" \
    -subj "/CN=${cn}" -addext "subjectAltName=DNS:${cn}" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "extendedKeyUsage=serverAuth" >/dev/null 2>&1
}

make_pair a secentral-a
make_pair b secentral-b
secentral_tls_pair_valid "${TMP}/a.crt" "${TMP}/a.key" || fail "matching pair rejected"
if secentral_tls_pair_valid "${TMP}/a.crt" "${TMP}/b.key"; then
  fail "mismatched certificate/key accepted"
fi
if secentral_tls_pair_valid "${TMP}/missing.crt" "${TMP}/a.key"; then
  fail "missing certificate accepted"
fi
secentral_tls_expires_within "${TMP}/a.crt" 259200 || fail "short-lived certificate should be detected as expiring within three days"
if secentral_tls_expires_within "${TMP}/a.crt" 1; then
  fail "fresh two-day certificate incorrectly considered expired within one second"
fi

# Exercise the exact management-certificate profile independently of the
# system-changing installer body.
openssl req -x509 -newkey rsa:3072 -sha256 -noenc -days 825 \
  -keyout "${TMP}/management.key" -out "${TMP}/management.crt" \
  -subj "/CN=secentral-test" \
  -addext "subjectAltName=DNS:secentral-test,DNS:secentral-test.local,IP:127.0.0.1,IP:::1" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth" >/dev/null 2>&1
secentral_tls_pair_valid "${TMP}/management.crt" "${TMP}/management.key" \
  || fail "exact management TLS profile failed pair validation"
management_text="$(openssl x509 -in "${TMP}/management.crt" -noout -text)"
grep -Fq 'Public-Key: (3072 bit)' <<<"$management_text" || fail "management key is not RSA-3072"
grep -Fq 'CA:FALSE' <<<"$management_text" || fail "management certificate is not a leaf"
grep -Fq 'TLS Web Server Authentication' <<<"$management_text" || fail "serverAuth EKU missing"
grep -Fq 'Digital Signature, Key Encipherment' <<<"$management_text" || fail "TLS key usage missing"
grep -Fq 'DNS:secentral-test' <<<"$management_text" || fail "management SAN DNS entry missing"
grep -Fq 'IP Address:127.0.0.1' <<<"$management_text" || fail "management SAN loopback entry missing"

grep -Fq -- '-newkey rsa:3072 -sha256 -noenc -days 825' "${ROOT}/installer/install.sh" \
  || fail "installer TLS generation profile drifted"
grep -Fq 'LoadCredential=secentral-tls-key:/etc/secentral/tls/server.key' "${ROOT}/configs/systemd/secentral-manager.service" \
  || fail "systemd private-key credential missing"
grep -Fq 'TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12}' "${ROOT}/cmd/manager/main.go" \
  || fail "explicit TLS 1.2 minimum missing"

echo "PASS: TLS generation, certificate/key matching, expiry checks and systemd credential boundary are present"

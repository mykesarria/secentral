#!/usr/bin/env bash
# TLS material validation helpers for the SECENTRAL installer.

secentral_tls_pair_valid() {
  local cert="$1" key="$2" cert_pub key_pub
  [[ -s "$cert" && -s "$key" ]] || return 1
  openssl x509 -in "$cert" -noout >/dev/null 2>&1 || return 1
  openssl pkey -in "$key" -noout -check >/dev/null 2>&1 || return 1
  openssl x509 -in "$cert" -noout -checkend 0 >/dev/null 2>&1 || return 1

  cert_pub="$(openssl x509 -in "$cert" -pubkey -noout 2>/dev/null \
    | openssl pkey -pubin -outform DER 2>/dev/null \
    | sha256sum | awk '{print $1}')" || return 1
  key_pub="$(openssl pkey -in "$key" -pubout -outform DER 2>/dev/null \
    | sha256sum | awk '{print $1}')" || return 1
  [[ -n "$cert_pub" && "$cert_pub" == "$key_pub" ]]
}

secentral_tls_expires_within() {
  local cert="$1" seconds="$2"
  [[ "$seconds" =~ ^[0-9]+$ ]] || return 2
  # openssl x509 -checkend exits non-zero when the certificate expires within
  # the requested interval (or is already expired).
  ! openssl x509 -in "$cert" -noout -checkend "$seconds" >/dev/null 2>&1
}

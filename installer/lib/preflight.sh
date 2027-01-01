#!/usr/bin/env bash
# Pure preflight helpers shared by the installer and its tests.

secentral_listen_port() {
  local listen_addr="$1" port
  port="${listen_addr##*:}"
  [[ "$port" =~ ^[0-9]+$ ]] || return 1
  (( port >= 1 && port <= 65535 )) || return 1
  printf '%s\n' "$port"
}

secentral_read_env_value() {
  local env_file="$1" key="$2" line value
  [[ -r "$env_file" ]] || return 1
  line="$(awk -v key="$key" '
    index($0, key "=") == 1 { value=substr($0, length(key)+2) }
    END { if (value != "") print value }
  ' "$env_file")"
  [[ -n "$line" ]] || return 1
  value="$line"
  if (( ${#value} >= 2 )); then
    local first last
    first="${value:0:1}"
    last="${value: -1}"
    if [[ "$first" == '"' && "$last" == '"' ]]; then
      value="${value:1:${#value}-2}"
    fi
  fi
  printf '%s\n' "$value"
}

resolve_manager_listen_addr() {
  local env_file="$1" new_default="$2" legacy_default="$3" existing
  existing="$(secentral_read_env_value "$env_file" SECENTRAL_LISTEN 2>/dev/null || true)"
  if [[ -z "$existing" || "$existing" == "$legacy_default" ]]; then
    printf '%s\n' "$new_default"
    return 0
  fi
  printf '%s\n' "$existing"
}

secentral_port_listeners() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -H -ltnp "sport = :${port}" 2>/dev/null || true
    return 0
  fi
  return 0
}

secentral_listener_is_current_manager() {
  grep -E -q 'secentral-manager|/usr/local/bin/secentral-manager'
}

# Detect up to five TCP ports currently owned by sshd.
# No active sshd is a valid state and must return success with no output; the
# installer runs under `set -euo pipefail`, so an empty grep-style result must
# never abort preflight.
secentral_detect_ssh_ports() {
  command -v ss >/dev/null 2>&1 || return 0

  ss -H -ltnp 2>/dev/null | awk '
    /sshd/ {
      n = split($4, parts, ":")
      port = parts[n]
      if (port ~ /^[0-9]+$/ && !seen[port]++ && count < 5) {
        print port
        count++
      }
    }
  ' || true
}

# Returns success when the port is available or already owned by an existing
# SECENTRAL Manager during an upgrade. On conflict it returns failure and emits
# a concise diagnostic on stdout for the installer to display.
check_manager_port_available() {
  local listen_addr="$1" port listeners compact
  port="$(secentral_listen_port "$listen_addr")" || {
    printf 'Invalid SECENTRAL listen address: %s\n' "$listen_addr"
    return 1
  }

  listeners="$(secentral_port_listeners "$port")"
  [[ -n "${listeners//[[:space:]]/}" ]] || return 0

  if printf '%s\n' "$listeners" | secentral_listener_is_current_manager; then
    return 0
  fi

  compact="$(printf '%s\n' "$listeners" | tr '\n' ' ' | sed -E 's/[[:space:]]+/ /g; s/^ //; s/ $//')"
  printf 'Management port %s is already occupied by another process. Stop the old service or change the installer LISTEN_ADDR before installing. Listener: %s\n' \
    "$port" "${compact:-unknown}"
  return 1
}

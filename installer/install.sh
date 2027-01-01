#!/usr/bin/env bash
# =============================================================================
# SECENTRAL Installer — Ubuntu/Debian families and derivatives
# =============================================================================
# Usage:
#   sudo bash install.sh [--mode host|gateway] [--iface eth0]
#                        [--wan eth0] [--lan eth1]
#                        [--no-suricata] [--dev] [--rebuild] [-v|--verbose]
#                        [--go-archive /path/to/go.tar.gz]
#
# Mode "host": Protects a single machine (desktop/server/VM).
#              Only needs ONE interface — the machine's default.
#              No forwarding, no NAT. Input/Output filter only.
#
# Mode "gateway": Firewall de borda (like OPNsense/pfSense).
#                 Needs TWO interfaces — WAN (uplink) + LAN (internal).
#                 Enables IP forwarding, NAT, and forward chain.
#
# What this script does:
#   1. Checks prerequisites (supported Ubuntu/Debian family, root, internet)
#   2. Installs system packages (nftables, unbound, suricata-optional)
#   3. Creates secentral user/group and directory structure
#   4. Copies binaries and sets Linux capabilities
#   5. Writes initial configuration files (unbound, nftables)
#   6. Configures Unbound stopped by default; activation remains an explicit web operation
#   7. Downloads and formats DNS + IP blocklists
#   8. Installs and enables systemd services
#   9. Starts services and verifies health
# =============================================================================
set -euo pipefail
IFS=$'\n\t'

# ── Colors ────────────────────────────────────────────────────
RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'
BLUE='\033[0;34m'; BOLD='\033[1m'; RESET='\033[0m'

info()    { echo -e "${BLUE}[INFO]${RESET}  $*"; }
ok()      { echo -e "${GREEN}[OK]${RESET}    $*"; }
warn()    { echo -e "${YELLOW}[WARN]${RESET}  $*"; }
error()   { echo -e "${RED}[ERROR]${RESET} $*" >&2; exit 1; }
step()    { echo -e "\n${BOLD}${BLUE}━━ $* ${RESET}"; }
progress() { echo -e "${BLUE}[....]${RESET}  $*"; }
debug() {
  [[ "${VERBOSE:-false}" == true ]] || return 0
  echo -e "${BLUE}[DEBUG]${RESET} $*"
}

# Retry a read-only validation while making slow hardware and transient
# failures visible. The command is evaluated explicitly so `set -e` cannot
# turn an expected failed attempt into an installer exit.
retry_with_progress() {
  local label="$1" attempts="$2" delay_seconds="$3" attempt
  shift 3

  [[ "$attempts" =~ ^[1-9][0-9]*$ ]] || return 2
  [[ "$delay_seconds" =~ ^[0-9]+$ ]] || return 2

  for ((attempt = 1; attempt <= attempts; attempt++)); do
    progress "${label} — attempt ${attempt}/${attempts}"
    if "$@"; then
      return 0
    fi
    if (( attempt < attempts && delay_seconds > 0 )); then
      sleep "$delay_seconds"
    fi
  done
  return 1
}

unbound_control_ready() {
  unbound-control status >/dev/null 2>&1
}

dns_answer_available() {
  local server="$1" name="$2" record_type="$3" timeout_seconds="$4" answer
  answer="$(dig "@${server}" "$name" "$record_type" \
    "+time=${timeout_seconds}" +tries=1 +short 2>/dev/null)" || return 1
  printf '%s\n' "$answer" | grep -q '[^[:space:]]'
}

gateway_masquerade_ready() {
  [[ "${MODE:-host}" == "gateway" && -n "${WAN_IFACE:-}" ]] || return 1
  if nft list table ip secentral_nat 2>/dev/null | grep -Eq 'oifname[[:space:]]+"?'"${WAN_IFACE}"'"?[[:space:]].*masquerade|masquerade.*oifname[[:space:]]+"?'"${WAN_IFACE}"'"?'; then
    return 0
  fi
  nft list ruleset 2>/dev/null | grep -Eq 'oifname[[:space:]]+"?'"${WAN_IFACE}"'"?[[:space:]].*masquerade'
}

initial_dhcp_runtime_ready() {
  [[ -s "${CONFIG_DIR}/dnsmasq-dhcp.conf" ]] || return 1
  dnsmasq --test --conf-file="${CONFIG_DIR}/dnsmasq-dhcp.conf" >/dev/null 2>&1 || return 1
  systemctl is-active --quiet secentral-dhcp || return 1
  # systemd can briefly report active before dnsmasq drops privileges and opens
  # the lease database. Require a second observation after that startup window.
  sleep 1
  systemctl is-active --quiet secentral-dhcp
}

# ── Defaults ──────────────────────────────────────────────────
MODE="host"
IFACE=""          # For host mode: single interface (auto-detected if empty)
WAN_IFACE=""      # For gateway mode only
LAN_IFACE=""      # For gateway mode only
# Gateway first-provisioning. Existing scripted installs stay system-managed
# unless these values are supplied; the interactive wizard enables a managed
# LAN by default and explicitly asks where the web panel should be reachable.
WAN_ADDRESS_MODE="system"  # system | static
WAN_IPV4_CIDR=""
WAN_GATEWAY=""
LAN_IPV4_CIDR=""
LAN_DHCP_ENABLED=false
LAN_DHCP_START=""
LAN_DHCP_END=""
LAN_DHCP_DNS=""          # comma-separated DHCPv4 DNS servers
UNBOUND_AUTOSTART=false   # Deliberately opt-in through the web interface
MANAGEMENT_ACCESS="lan"  # lan | wan-lan; appliance default is LAN-only
MANAGEMENT_ACCESS_SET=false
NETWORK_PROVISIONING=false
INSTALL_SURICATA=true
INSTALL_UNBOUND=true
INSTALL_LYNIS=true
INSTALL_CHKROOTKIT=true
INSTALL_WIREGUARD=true
DNS_PRESET="quad9-cf"  # quad9-cf | quad9 | cloudflare | custom
DNS_CUSTOM_ADDRS=""
MODE_SET=false         # true when --mode was explicitly passed (skips wizard)
DEV_MODE=false
FORCE_REBUILD=false
VERBOSE=false
GO_ARCHIVE_OVERRIDE="${SECENTRAL_GO_ARCHIVE:-}"
INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="/etc/secentral"
DATA_DIR="/var/lib/secentral"
PRIVILEGED_DATA_DIR="/var/lib/secentral-privileged"
RECOVERY_NFTABLES_PATH="${PRIVILEGED_DATA_DIR}/nftables-recovery.conf"
LOG_DIR="/var/log/secentral"
RUN_DIR="/var/run"
SECENTRAL_USER="secentral"
SECENTRAL_GROUP="secentral"
DNSTAP_GROUP="secentral-dnstap"
DNSTAP_SOCKET="/run/secentral-dnstap/dnstap.sock"
DNSTAP_ENABLED=false
RPZ_SIGNAL_NXDOMAIN_RA=false
DB_PATH="${DATA_DIR}/secentral.db"
UNBOUND_CONF="/etc/unbound/unbound.conf.d/secentral.conf"
UNBOUND_RPZ_NAME="secentral.rpz"
UNBOUND_RPZ_DIR="/var/lib/unbound/secentral/rpz"
UNBOUND_RPZ_ZONE="${UNBOUND_RPZ_DIR}/secentral.rpz"
UNBOUND_RPZ_CONF="/etc/unbound/unbound.conf.d/secentral-rpz.conf"
SURICATA_CONF="/etc/suricata/suricata-secentral.yaml"
SURICATA_DISABLE_CONF="${CONFIG_DIR}/suricata-disable.conf"
DEFAULT_LISTEN_ADDR="0.0.0.0:1699"
LEGACY_DEFAULT_LISTEN_ADDR="0.0.0.0:8080"
LISTEN_ADDR="$DEFAULT_LISTEN_ADDR"
SKIP_BLOCKLISTS=false

# Source-build fallback. Release bundles should ship dist/. Development
# archives reuse an existing Go 1.26.12+ installation when available. Otherwise
# the installer verifies and installs a dedicated, persistent toolchain under
# /opt/secentral so repeated installations do not download Go again.
GO_BOOTSTRAP_VERSION="1.27.5"
GO_BOOTSTRAP_SHA256="174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91"
GO_BOOTSTRAP_URL="https://go.dev/dl/go${GO_BOOTSTRAP_VERSION}.linux-amd64.tar.gz"
# 1.26.12 is the first 1.26 release with the net/http fixes the panel needs.
GO_MIN_VERSION="1.26.12"
NODE_MIN_VERSION="20.19.0"
NODE_BOOTSTRAP_VERSION="26.15.1"
NODE_BOOTSTRAP_SHA256="382e7f8a496c242fcfa2063d23d7904cb5b0629a6cb059e26548f047511e41ae"
NODE_BOOTSTRAP_URL="https://nodejs.org/dist/v${NODE_BOOTSTRAP_VERSION}/node-v${NODE_BOOTSTRAP_VERSION}-linux-x64.tar.xz"
GO_TOOLCHAIN_BASE="${SECENTRAL_GO_TOOLCHAIN_BASE:-/opt/secentral/toolchains}"
NODE_TOOLCHAIN_BASE="${SECENTRAL_NODE_TOOLCHAIN_BASE:-/opt/secentral/toolchains}"
GO_DOWNLOAD_CACHE="${SECENTRAL_GO_DOWNLOAD_CACHE:-/var/cache/secentral/downloads}"
GO_BUILD_CACHE="${SECENTRAL_GO_BUILD_CACHE:-/var/cache/secentral/go-build}"
GO_MOD_CACHE="${SECENTRAL_GO_MOD_CACHE:-/var/cache/secentral/go-mod}"
NPM_CACHE="${SECENTRAL_NPM_CACHE:-/var/cache/secentral/npm}"
NODE_BIN=""
NPM_BIN=""

# ── Global SCRIPT_DIR (needed by both dev and non-dev paths) ──────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=installer/lib/preflight.sh
. "${SCRIPT_DIR}/lib/preflight.sh"
# shellcheck source=installer/lib/input.sh
. "${SCRIPT_DIR}/lib/input.sh"
# shellcheck source=installer/lib/tls.sh
. "${SCRIPT_DIR}/lib/tls.sh"
# shellcheck source=installer/lib/state.sh
. "${SCRIPT_DIR}/lib/state.sh"

# Preserve explicit operator listener choices. Only the legacy installer
# default is migrated to the new SECENTRAL default port.
EXISTING_MANAGER_LISTEN="$(secentral_read_env_value "${CONFIG_DIR}/manager.env" SECENTRAL_LISTEN 2>/dev/null || true)"
MIGRATING_LEGACY_LISTENER=false
if [[ -z "${SECENTRAL_LISTEN_ADDR:-}" ]]; then
  if [[ "$EXISTING_MANAGER_LISTEN" == "$LEGACY_DEFAULT_LISTEN_ADDR" ]]; then
    MIGRATING_LEGACY_LISTENER=true
  fi
  LISTEN_ADDR="$(resolve_manager_listen_addr "${CONFIG_DIR}/manager.env" "$DEFAULT_LISTEN_ADDR" "$LEGACY_DEFAULT_LISTEN_ADDR")"
else
  LISTEN_ADDR="$SECENTRAL_LISTEN_ADDR"
fi
MANAGER_PORT="$(secentral_listen_port "$LISTEN_ADDR")" || error "Invalid management listen address: $LISTEN_ADDR"

# Return success when version $1 is greater than or equal to $2.
version_ge() {
  [[ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" == "$2" ]]
}

go_version_of() {
  local go_bin="$1" raw
  [[ -x "$go_bin" ]] || return 1
  raw="$(GOTOOLCHAIN=local "$go_bin" version 2>/dev/null | awk '{print $3}')" || return 1
  raw="${raw#go}"
  [[ "$raw" =~ ^[0-9]+\.[0-9]+([.][0-9]+)?([a-zA-Z0-9.-]+)?$ ]] || return 1
  printf '%s\n' "$raw"
}

node_version_of() {
  local node_bin="$1" raw
  [[ -x "$node_bin" ]] || return 1
  raw="$($node_bin --version 2>/dev/null)" || return 1
  raw="${raw#v}"
  [[ "$raw" =~ ^[0-9]+\.[0-9]+([.][0-9]+)?([a-zA-Z0-9.-]+)?$ ]] || return 1
  printf '%s\n' "$raw"
}

resolve_frontend_toolchain() {
  local source_root="$1" version install_root archive stage actual_sha
  [[ -f "${source_root}/webui/package.json" && -f "${source_root}/webui/package-lock.json" ]] || return 0

  NODE_BIN="$(command -v node 2>/dev/null || true)"
  NPM_BIN="$(command -v npm 2>/dev/null || true)"
  version="$(node_version_of "$NODE_BIN" || true)"
  if [[ -x "$NPM_BIN" && -n "$version" ]] && version_ge "$version" "$NODE_MIN_VERSION"; then
    info "Using existing Node.js ${version} from ${NODE_BIN}"
    return 0
  fi

  install_root="${NODE_TOOLCHAIN_BASE}/node${NODE_BOOTSTRAP_VERSION}"
  NODE_BIN="${install_root}/bin/node"
  NPM_BIN="${install_root}/bin/npm"
  version="$(node_version_of "$NODE_BIN" || true)"
  if [[ -x "$NPM_BIN" && -n "$version" ]] && version_ge "$version" "$NODE_MIN_VERSION"; then
    info "Reusing SECENTRAL Node.js ${version} from ${NODE_BIN}"
    return 0
  fi

  warn "No compatible Node.js installation was found; installing a verified SECENTRAL toolchain"
  command -v curl >/dev/null 2>&1 || error "curl is required to install Node.js"
  command -v sha256sum >/dev/null 2>&1 || error "sha256sum is required to verify Node.js"
  command -v tar >/dev/null 2>&1 || error "tar is required to install Node.js"

  archive="${GO_DOWNLOAD_CACHE}/node-v${NODE_BOOTSTRAP_VERSION}-linux-x64.tar.xz"
  install -d -m 755 "$NODE_TOOLCHAIN_BASE" "$GO_DOWNLOAD_CACHE"
  if [[ -f "$archive" ]]; then
    actual_sha="$(sha256sum "$archive" | awk '{print $1}')"
    if [[ "$actual_sha" != "$NODE_BOOTSTRAP_SHA256" ]]; then
      rm -f "$archive"
    fi
  fi
  if [[ ! -f "$archive" ]]; then
    curl --proto '=https' --tlsv1.2 --fail --location --retry 3 \
      --output "${archive}.part" "$NODE_BOOTSTRAP_URL" || \
      error "Unable to download Node.js ${NODE_BOOTSTRAP_VERSION} securely"
    actual_sha="$(sha256sum "${archive}.part" | awk '{print $1}')"
    [[ "$actual_sha" == "$NODE_BOOTSTRAP_SHA256" ]] || {
      rm -f "${archive}.part"
      error "Node.js archive checksum verification failed"
    }
    mv "${archive}.part" "$archive"
  fi

  stage="$(mktemp -d "${NODE_TOOLCHAIN_BASE}/.node${NODE_BOOTSTRAP_VERSION}.XXXXXX")"
  if ! tar -C "$stage" --strip-components=1 -xJf "$archive"; then
    rm -rf "$stage"
    error "Unable to extract the verified Node.js archive"
  fi
  rm -rf "$install_root"
  mv "$stage" "$install_root"
  NODE_BIN="${install_root}/bin/node"
  NPM_BIN="${install_root}/bin/npm"
  version="$(node_version_of "$NODE_BIN" || true)"
  [[ -x "$NPM_BIN" && -n "$version" ]] && version_ge "$version" "$NODE_MIN_VERSION" || \
    error "Node.js ${NODE_MIN_VERSION}+ with npm is required to rebuild the WebUI"
  ok "Verified Node.js ${version} and npm installed for the SECENTRAL WebUI build"
}

# Quote a value for a systemd EnvironmentFile without evaluating it as shell.
systemd_env_quote() {
  local value="$1"
  value="${value//\\/\\\\}"
  value="${value//\"/\\\"}"
  printf '"%s"' "$value"
}

add_go_candidate() {
  local candidate="$1"
  [[ -n "$candidate" && -x "$candidate" ]] || return 0
  candidate="$(readlink -f "$candidate" 2>/dev/null || printf '%s' "$candidate")"
  [[ -n "${_GO_CANDIDATE_SEEN[$candidate]:-}" ]] && return 0
  _GO_CANDIDATE_SEEN["$candidate"]=1
  _GO_CANDIDATES+=("$candidate")
}

collect_go_candidates() {
  local candidate user_home
  local -a _extra_candidates=()
  declare -gA _GO_CANDIDATE_SEEN=()
  declare -ga _GO_CANDIDATES=()

  # Explicit candidates are useful for custom/offline deployments and tests.
  if [[ -n "${SECENTRAL_GO_CANDIDATES:-}" ]]; then
    local old_ifs="$IFS"
    IFS=':' read -r -a _extra_candidates <<< "$SECENTRAL_GO_CANDIDATES"
    IFS="$old_ifs"
    for candidate in "${_extra_candidates[@]}"; do
      add_go_candidate "$candidate"
    done
  fi

  candidate="$(command -v go 2>/dev/null || true)"
  add_go_candidate "$candidate"

  # sudo commonly replaces PATH and omits /usr/local/go/bin, even when the
  # invoking user can run `go version`. Probe standard installation paths.
  add_go_candidate /usr/local/go/bin/go
  add_go_candidate /usr/local/bin/go
  add_go_candidate /usr/bin/go
  add_go_candidate /snap/bin/go
  add_go_candidate /opt/go/bin/go
  add_go_candidate "${GO_TOOLCHAIN_BASE}/current/go/bin/go"
  add_go_candidate "${GO_TOOLCHAIN_BASE}/go${GO_BOOTSTRAP_VERSION}/go/bin/go"

  shopt -s nullglob
  for candidate in /usr/lib/go-*/bin/go "${GO_TOOLCHAIN_BASE}"/go*/go/bin/go; do
    add_go_candidate "$candidate"
  done
  shopt -u nullglob

  if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]]; then
    user_home="$(getent passwd "$SUDO_USER" 2>/dev/null | awk -F: '{print $6}')"
    if [[ -n "$user_home" ]]; then
      add_go_candidate "${user_home}/.local/go/bin/go"
      add_go_candidate "${user_home}/go/bin/go"
    fi

    # Also inspect the invoking user's login environment without trusting its
    # output as shell code. The selected file is executed directly afterwards.
    if command -v runuser >/dev/null 2>&1; then
      candidate="$(runuser -u "$SUDO_USER" -- sh -lc 'command -v go 2>/dev/null' 2>/dev/null | tail -n1 || true)"
      add_go_candidate "$candidate"
      candidate="$(runuser -u "$SUDO_USER" -- sh -lc 'GOTOOLCHAIN=auto go env GOROOT 2>/dev/null' 2>/dev/null | tail -n1 || true)"
      if [[ -n "$candidate" ]]; then
        add_go_candidate "${candidate}/bin/go"
      fi
    fi
  fi
}

find_compatible_go() {
  local candidate version best_bin="" best_version=""
  collect_go_candidates

  for candidate in "${_GO_CANDIDATES[@]}"; do
    version="$(go_version_of "$candidate" || true)"
    [[ -n "$version" ]] || continue
    if version_ge "$version" "$GO_MIN_VERSION"; then
      # Keep the first candidate when releases are equivalent. Explicit
      # SECENTRAL_GO_CANDIDATES are collected first, so a later system path
      # must replace one only when it is strictly newer.
      if [[ -z "$best_version" ]] || {
        version_ge "$version" "$best_version" && ! version_ge "$best_version" "$version"
      }; then
        best_bin="$candidate"
        best_version="$version"
      fi
    fi
  done

  if [[ -n "$best_bin" ]]; then
    GO_BIN="$best_bin"
    GO_VERSION_SELECTED="$best_version"
    return 0
  fi
  return 1
}

verify_go_archive() {
  local archive="$1"
  [[ -f "$archive" ]] || return 1
  printf '%s  %s\n' "$GO_BOOTSTRAP_SHA256" "$archive" \
    | sha256sum --check --status
}

select_go_archive() {
  local source_root="$1" archive_name candidate cached_archive tmp_archive user_home=""
  local -a archive_candidates=()
  archive_name="go${GO_BOOTSTRAP_VERSION}.linux-amd64.tar.gz"
  cached_archive="${GO_DOWNLOAD_CACHE}/${archive_name}"

  if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]]; then
    user_home="$(getent passwd "$SUDO_USER" 2>/dev/null | awk -F: '{print $6}')"
  fi

  if [[ -n "$GO_ARCHIVE_OVERRIDE" ]]; then
    candidate="$(readlink -f "$GO_ARCHIVE_OVERRIDE" 2>/dev/null || printf '%s' "$GO_ARCHIVE_OVERRIDE")"
    [[ -f "$candidate" ]] || error "Go archive not found: ${GO_ARCHIVE_OVERRIDE}"
    verify_go_archive "$candidate" \
      || error "Local Go archive checksum verification failed: ${candidate}"
    GO_ARCHIVE_SELECTED="$candidate"
    info "Using verified local Go archive: $candidate"
    return 0
  fi

  # Permit offline installation by placing the official archive beside the
  # project, installer, in the invoking user's home, or in the SECENTRAL cache.
  archive_candidates+=(
    "${source_root}/${archive_name}"
    "${SCRIPT_DIR}/${archive_name}"
  )
  [[ -n "$user_home" ]] && archive_candidates+=("${user_home}/${archive_name}")
  archive_candidates+=("$cached_archive")

  for candidate in "${archive_candidates[@]}"; do
    if [[ -f "$candidate" ]]; then
      if verify_go_archive "$candidate"; then
        GO_ARCHIVE_SELECTED="$candidate"
        info "Using cached Go ${GO_BOOTSTRAP_VERSION} archive: $candidate"
        return 0
      fi
      warn "Ignoring Go archive with an invalid checksum: $candidate"
      [[ "$candidate" == "$cached_archive" ]] && rm -f "$candidate"
    fi
  done

  command -v curl >/dev/null 2>&1 || error "curl is required to download Go"
  install -d -m 755 "$GO_DOWNLOAD_CACHE"
  tmp_archive="${cached_archive}.part.$$"
  rm -f "$tmp_archive"

  info "Downloading Go ${GO_BOOTSTRAP_VERSION} once into ${GO_DOWNLOAD_CACHE}"
  if ! curl --fail --location --proto '=https' --tlsv1.2 \
      --retry 3 --retry-delay 2 \
      "$GO_BOOTSTRAP_URL" --output "$tmp_archive"; then
    rm -f "$tmp_archive"
    error "Unable to download Go securely. Install Go ${GO_MIN_VERSION}+ or rerun with --go-archive /path/to/${archive_name}. Do not disable TLS verification."
  fi

  verify_go_archive "$tmp_archive" || {
    rm -f "$tmp_archive"
    error "Downloaded Go toolchain checksum verification failed"
  }
  mv -f "$tmp_archive" "$cached_archive"
  chmod 644 "$cached_archive"
  GO_ARCHIVE_SELECTED="$cached_archive"
}

install_dedicated_go_toolchain() {
  local source_root="$1" install_root stage version
  install_root="${GO_TOOLCHAIN_BASE}/go${GO_BOOTSTRAP_VERSION}"

  if [[ -x "${install_root}/go/bin/go" ]]; then
    version="$(go_version_of "${install_root}/go/bin/go" || true)"
    if [[ -n "$version" ]] && version_ge "$version" "$GO_MIN_VERSION"; then
      GO_BIN="${install_root}/go/bin/go"
      GO_VERSION_SELECTED="$version"
      info "Reusing SECENTRAL Go $version from $GO_BIN"
      return 0
    fi
  fi

  command -v sha256sum >/dev/null 2>&1 || error "sha256sum is required to verify Go"
  command -v tar >/dev/null 2>&1 || error "tar is required to install Go"
  select_go_archive "$source_root"

  install -d -m 755 "$GO_TOOLCHAIN_BASE"
  stage="$(mktemp -d "${GO_TOOLCHAIN_BASE}/.go${GO_BOOTSTRAP_VERSION}.XXXXXX")"
  if ! tar -C "$stage" -xzf "$GO_ARCHIVE_SELECTED"; then
    rm -rf "$stage"
    error "Unable to extract the verified Go archive"
  fi

  version="$(go_version_of "${stage}/go/bin/go" || true)"
  if [[ -z "$version" ]] || ! version_ge "$version" "$GO_MIN_VERSION"; then
    rm -rf "$stage"
    error "Extracted Go toolchain is invalid or older than ${GO_MIN_VERSION}"
  fi

  rm -rf "$install_root" "${GO_TOOLCHAIN_BASE}/current"
  mv "$stage" "$install_root"
  ln -s "$install_root" "${GO_TOOLCHAIN_BASE}/current"
  GO_BIN="${install_root}/go/bin/go"
  GO_VERSION_SELECTED="$version"
  ok "Go $version installed for SECENTRAL at $install_root"
}

# Resolve a suitable compiler. Prefer any existing Go 1.26.12+ installation,
# including /usr/local/go when sudo's secure_path hides it. Bootstrap only when
# no compatible compiler exists, and keep that verified toolchain for reuse.
resolve_go_toolchain() {
  local source_root
  source_root="$(cd "${SCRIPT_DIR}/.." && pwd)"

  if find_compatible_go; then
    info "Using existing Go ${GO_VERSION_SELECTED} from ${GO_BIN}"
    return 0
  fi

  warn "No Go ${GO_MIN_VERSION}+ installation was found"
  install_dedicated_go_toolchain "$source_root"
}

run_source_build_pipeline() (
  local source_root="$1" build_dir="$2"
  local version build_time commit

  cd "$source_root" || exit 1
  version="$(git describe --tags --always --dirty 2>/dev/null || cat VERSION 2>/dev/null || printf 'development')"
  build_time="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  commit="$(git rev-parse --short HEAD 2>/dev/null || printf 'unknown')"
  if [[ -n "$NODE_BIN" ]]; then
    export PATH="$(dirname "$NODE_BIN"):$PATH"
  fi
  export PATH="$(dirname "$GO_BIN"):$PATH"
  export GOTOOLCHAIN=local
  export CGO_ENABLED=0
  export GOCACHE="$GO_BUILD_CACHE"
  export GOMODCACHE="$GO_MOD_CACHE"
  # Source archives may be unpacked below an unrelated or unreadable parent
  # repository. Version information is supplied explicitly through ldflags.
  export GOFLAGS='-mod=readonly -buildvcs=false'

  if [[ -f "${source_root}/webui/package.json" && -f "${source_root}/webui/package-lock.json" ]]; then
    export npm_config_cache="$NPM_CACHE"
    "$NPM_BIN" --prefix "${source_root}/webui" ci --no-audit --no-fund || exit 1
    "$NPM_BIN" --prefix "${source_root}/webui" run build || exit 1
  fi

  # Do not rely on errexit here. This function is called from `if ! ...`,
  # which disables Bash's implicit `set -e` behaviour inside the tested
  # command. Every stage exits explicitly so a failed test can never be
  # followed by successful builds and reported as a valid installation.
  "$GO_BIN" mod download || exit 1
  "$GO_BIN" mod verify || exit 1
  "$GO_BIN" test ./... || exit 1
  "$GO_BIN" build -trimpath \
    -ldflags="-s -w -X main.version=${version} -X main.buildTime=${build_time} -X main.commit=${commit}" \
    -o "${build_dir}/secentral-manager" ./cmd/manager || exit 1
  "$GO_BIN" build -trimpath -ldflags="-s -w" \
    -o "${build_dir}/secentral-netdaemon" ./cmd/netdaemon || exit 1
)

build_binaries_if_missing() {
  local source_root manager daemon build_dir build_log
  source_root="$(cd "${SCRIPT_DIR}/.." && pwd)"
  manager="${source_root}/dist/secentral-manager"
  daemon="${source_root}/dist/secentral-netdaemon"

  if [[ "$FORCE_REBUILD" != true && -x "$manager" && -x "$daemon" ]]; then
    local tree_version
    tree_version="$(tr -d '[:space:]' < "${source_root}/VERSION" 2>/dev/null || true)"
    if [[ "$tree_version" == *-dev* ]]; then
      warn "Development source tree detected; ignoring bundled binaries and rebuilding to prevent stale embedded UI/backend code"
      FORCE_REBUILD=true
    else
      ok "Using bundled SECENTRAL binaries"
      return 0
    fi
  fi

  [[ -f "${source_root}/go.mod" ]] \
    || error "Binaries are missing and source tree has no go.mod"
  [[ -f "${source_root}/go.sum" ]] \
    || error "Binaries are missing and source tree has no go.sum"
  [[ -d "${source_root}/cmd/manager" && -d "${source_root}/cmd/netdaemon" ]] \
    || error "Binaries are missing and source tree is incomplete"

  if [[ "$FORCE_REBUILD" == true ]]; then
    info "Rebuilding SECENTRAL binaries from source"
  else
    warn "Pre-built binaries not found; compiling from source"
  fi
  resolve_frontend_toolchain "$source_root"
  resolve_go_toolchain

  install -d -m 755 "$GO_BUILD_CACHE" "$GO_MOD_CACHE" "$NPM_CACHE"
  mkdir -p "${source_root}/dist"
  build_dir="$(mktemp -d /tmp/secentral-build.XXXXXX)"
  build_log="$(mktemp /tmp/secentral-build-log.XXXXXX)"

  debug "Build workspace: ${build_dir}"
  debug "Go cache: ${GO_BUILD_CACHE} · module cache: ${GO_MOD_CACHE}"
  if [[ "$VERBOSE" == true ]]; then
    if ! run_source_build_pipeline "$source_root" "$build_dir" 2>&1 | tee "$build_log"; then
      rm -rf "$build_dir"
      error "SECENTRAL source build or tests failed (log: ${build_log})"
    fi
  elif ! run_source_build_pipeline "$source_root" "$build_dir" >"$build_log" 2>&1; then
    cat "$build_log" >&2
    rm -rf "$build_dir"
    error "SECENTRAL source build or tests failed (log: ${build_log})"
  fi

  [[ -x "${build_dir}/secentral-manager" && -x "${build_dir}/secentral-netdaemon" ]] \
    || { rm -rf "$build_dir"; error "Build completed without producing both binaries"; }

  # Replace dist only after tests and both builds succeed, preventing a partial
  # or stale release when one command fails midway.
  install -m 755 "${build_dir}/secentral-manager" "$manager"
  install -m 755 "${build_dir}/secentral-netdaemon" "$daemon"
  rm -rf "$build_dir"
  rm -f "$build_log"
  ok "SECENTRAL binaries compiled and tested with Go ${GO_VERSION_SELECTED}"
}

ensure_unbound_rpz_zone() {
  local _rpz_signal_line=""
  if [[ "$RPZ_SIGNAL_NXDOMAIN_RA" == true ]]; then
    _rpz_signal_line="    rpz-signal-nxdomain-ra: yes"
  fi
  install -d -o root -g unbound -m 750 "$UNBOUND_RPZ_DIR"

  if [[ ! -s "$UNBOUND_RPZ_ZONE" ]]; then
    local _serial _tmp
    _serial="$(date +%s)"
    _tmp="$(mktemp "${UNBOUND_RPZ_DIR}/.secentral-rpz.XXXXXX")"
    cat > "$_tmp" <<EOF
; SECENTRAL managed RPZ — empty initial policy
\$TTL 60
\$ORIGIN ${UNBOUND_RPZ_NAME}.
@ IN SOA localhost. root.localhost. (
    ${_serial} ; serial
    3600 ; refresh
    600 ; retry
    86400 ; expire
    60 ; minimum
)
@ IN NS localhost.
EOF
    chown root:unbound "$_tmp"
    chmod 640 "$_tmp"
    mv -f "$_tmp" "$UNBOUND_RPZ_ZONE"
  fi
  chown root:unbound "$UNBOUND_RPZ_ZONE"
  chmod 640 "$UNBOUND_RPZ_ZONE"

  cat > "$UNBOUND_RPZ_CONF" <<EOF
# SECENTRAL aggregate Response Policy Zone.
# The zone data is generated atomically by secentral-netdaemon.
rpz:
    name: "${UNBOUND_RPZ_NAME}"
    zonefile: "${UNBOUND_RPZ_ZONE}"
${_rpz_signal_line}
EOF
  chown root:unbound "$UNBOUND_RPZ_CONF"
  chmod 640 "$UNBOUND_RPZ_CONF"

  # Remove the obsolete local-zone include used by older development builds.
  rm -f /etc/unbound/secentral/blocklist.conf 2>/dev/null || true
  rmdir /etc/unbound/secentral 2>/dev/null || true
}

ensure_unbound_root_anchor() {
  install -d -o unbound -g unbound -m 755 /var/lib/unbound

  if [[ ! -s /var/lib/unbound/root.key ]]; then
    if [[ -s /usr/share/dns/root.key ]]; then
      install -o unbound -g unbound -m 644 \
        /usr/share/dns/root.key /var/lib/unbound/root.key
    elif command -v unbound-anchor >/dev/null 2>&1; then
      unbound-anchor -a /var/lib/unbound/root.key \
        || error "Unable to initialize the Unbound DNSSEC trust anchor"
      chown unbound:unbound /var/lib/unbound/root.key
      chmod 644 /var/lib/unbound/root.key
    else
      error "Unbound DNSSEC root anchor is unavailable"
    fi
  fi

  # Debian/Ubuntu normally ship this fragment. Recreate it only when a
  # derivative omits it, avoiding duplicate auto-trust-anchor directives.
  if [[ ! -f /etc/unbound/unbound.conf.d/root-auto-trust-anchor-file.conf ]]; then
    cat > /etc/unbound/unbound.conf.d/00-secentral-root-anchor.conf <<'EOF'
server:
    auto-trust-anchor-file: "/var/lib/unbound/root.key"
EOF
    chown root:root /etc/unbound/unbound.conf.d/00-secentral-root-anchor.conf
    chmod 644 /etc/unbound/unbound.conf.d/00-secentral-root-anchor.conf
  fi
}

configure_unbound_apparmor() {
  local profile="/etc/apparmor.d/usr.sbin.unbound"
  local local_profile="/etc/apparmor.d/local/usr.sbin.unbound"

  [[ -f "$profile" ]] || return 0
  mkdir -p /etc/apparmor.d/local
  touch "$local_profile"

  # Replace only SECENTRAL's managed block and preserve administrator rules.
  sed -i '/# BEGIN SECENTRAL DNSTAP/,/# END SECENTRAL DNSTAP/d' "$local_profile"
  cat >> "$local_profile" <<'EOF'
# BEGIN SECENTRAL DNSTAP
  /run/secentral-dnstap/ r,
  /run/secentral-dnstap/** rw,
  /var/lib/unbound/secentral/ r,
  /var/lib/unbound/secentral/rpz/ r,
  /var/lib/unbound/secentral/rpz/** r,
# END SECENTRAL DNSTAP
EOF

  if command -v apparmor_parser >/dev/null 2>&1; then
    apparmor_parser -r -W -T "$profile" \
      || error "Failed to reload the Unbound AppArmor profile"
    ok "Unbound AppArmor profile allows the SECENTRAL dnstap socket"
  else
    warn "AppArmor profile found but apparmor_parser is unavailable"
  fi
}

configure_dnsmasq_apparmor() {
  local profile="/etc/apparmor.d/usr.sbin.dnsmasq"
  local local_profile="/etc/apparmor.d/local/usr.sbin.dnsmasq"

  # Debian/Ubuntu may confine /usr/sbin/dnsmasq with AppArmor. The stock
  # profile permits its distribution lease database but not SECENTRAL's
  # dedicated state path, so Unix ownership alone is insufficient. Extend
  # only the site-local include instead of weakening or disabling AppArmor.
  if [[ ! -f "$profile" ]]; then
    if command -v apparmor_parser >/dev/null 2>&1; then
      info "dnsmasq AppArmor profile is not installed; using explicit Unix/systemd access controls"
    fi
    return 0
  fi
  mkdir -p /etc/apparmor.d/local
  touch "$local_profile"

  # Replace only SECENTRAL's managed block and preserve administrator rules.
  sed -i '/# BEGIN SECENTRAL DHCP/,/# END SECENTRAL DHCP/d' "$local_profile"
  cat >> "$local_profile" <<'EOF'
# BEGIN SECENTRAL DHCP
  /etc/secentral/dnsmasq-dhcp.conf r,
  /var/lib/secentral/dhcp/ r,
  /var/lib/secentral/dhcp/dnsmasq.leases rw,
# END SECENTRAL DHCP
EOF

  if command -v apparmor_parser >/dev/null 2>&1; then
    apparmor_parser -r -W -T "$profile" \
      || error "Failed to reload the dnsmasq AppArmor profile"
    ok "dnsmasq AppArmor profile allows the SECENTRAL DHCP lease database"
  else
    warn "dnsmasq AppArmor profile found but apparmor_parser is unavailable"
  fi
}

configure_unbound_systemd_access() {
  # Do not rely only on /etc/group enumeration. An explicit systemd
  # supplementary group makes the dnstap socket access deterministic across
  # Ubuntu, Linux Mint and Debian service-unit variations.
  install -d -m 755 /etc/systemd/system/unbound.service.d
  cat > /etc/systemd/system/unbound.service.d/90-secentral-dnstap.conf <<EOF
[Unit]
After=secentral-manager.service
Wants=secentral-manager.service

[Service]
SupplementaryGroups=${DNSTAP_GROUP}
EOF
  chmod 644 /etc/systemd/system/unbound.service.d/90-secentral-dnstap.conf
  systemctl daemon-reload
}

configure_runtime_sysctls() {
  cat > /etc/sysctl.d/99-secentral-runtime.conf <<'EOF'
# SECENTRAL runtime requirements
# Flow accounting is required for per-connection byte and packet counters.
net.netfilter.nf_conntrack_acct = 1

# Unbound requests 1 MiB socket buffers. Raise the kernel ceilings so it does
# not silently fall back to smaller buffers on Ubuntu/Debian defaults.
net.core.rmem_max = 1048576
net.core.wmem_max = 1048576
EOF

  local forwarding=0
  if [[ "$MODE" == "gateway" ]]; then
    forwarding=1
  fi
  cat > /etc/sysctl.d/99-secentral.conf <<EOF
# SECENTRAL — operating mode and network hardening
# Managed by the installer and secentral-netdaemon.
net.ipv4.ip_forward = ${forwarding}
# IPv6 routing is intentionally not provisioned in the basic Gateway phase.
# Keep it host-local until WAN IPv6/PD, LAN RA/DHCPv6 and firewall policy are
# configured as one coherent feature set.
net.ipv6.conf.all.forwarding = 0
net.ipv6.conf.default.forwarding = 0

# Baseline hardening
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv4.tcp_syncookies = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.log_martians = 1
EOF

  modprobe nf_conntrack 2>/dev/null \
    || warn "Unable to load nf_conntrack; the Connections screen may be unavailable"
  sysctl -q -p /etc/sysctl.d/99-secentral-runtime.conf \
    || warn "Some SECENTRAL runtime sysctls could not be applied"
  sysctl -q -p /etc/sysctl.d/99-secentral.conf \
    || error "Unable to apply SECENTRAL operating-mode sysctls"
}

# Interactive prompt helpers deliberately loop until a valid answer is
# supplied. Invalid input must never silently select a default because this
# installer changes firewall, DNS and service state as root.
PROMPT_RESULT=""
prompt_menu_choice() {
  local prompt="$1" default_choice="$2" max_choice="$3" raw parsed
  while true; do
    IFS= read -r -p "$prompt" raw || error "Entrada interativa encerrada inesperadamente"
    if parsed="$(secentral_parse_menu_choice "$raw" "$default_choice" "$max_choice")"; then
      PROMPT_RESULT="$parsed"
      return 0
    fi
    warn "Opção inválida. Informe um número entre 1 e ${max_choice}."
  done
}

prompt_yes_no() {
  local prompt="$1" default_answer="$2" raw parsed
  while true; do
    IFS= read -r -p "$prompt" raw || error "Entrada interativa encerrada inesperadamente"
    if parsed="$(secentral_parse_yes_no "$raw" "$default_answer")"; then
      PROMPT_RESULT="$parsed"
      return 0
    fi
    warn "Opção inválida. Responda S ou N."
  done
}

require_option_value() {
  local option="$1" count="$2" value="${3:-}"
  (( count >= 2 )) || error "${option} requires a value"
  [[ -n "$value" ]] || error "${option} requires a non-empty value"
}

show_installer_help() {
  cat <<'EOF'
Usage: sudo installer/install.sh [options]

  --mode host|gateway       Operating mode (skips interactive wizard)
  --iface IFACE             Host interface
  --wan IFACE               Gateway WAN interface
  --lan IFACE               Gateway LAN interface
  --wan-address-mode MODE   system | static (default: system)
  --wan-address CIDR        Static WAN IPv4 prefix, e.g. 203.0.113.2/29
  --wan-gateway IP          Static WAN next hop (required with --wan-address)
  --lan-address CIDR        Let SECENTRAL own the LAN IPv4 prefix
  --lan-dhcp on|off         Enable initial DHCP scope on the managed LAN
  --lan-dhcp-start IP       Initial DHCP pool start
  --lan-dhcp-end IP         Initial DHCP pool end
  --lan-dhcp-dns "IPS"      DNS servers announced by DHCP (required when DHCP is enabled)
  --management-access MODE  lan | wan-lan (web panel ingress; default: lan)
  --no-suricata             Do not install/configure Suricata
  --no-unbound              Do not install/configure Unbound
  --no-lynis                Do not install the Lynis on-demand auditor
  --no-chkrootkit           Do not install the chkrootkit on-demand scanner
  --no-wireguard            Do not install the WireGuard VPN backend
  --dns PRESET              quad9-cf | quad9 | cloudflare | custom
  --dns-custom "ADDRS"      Resolver list used with --dns custom
  --skip-bl                  Skip initial blocklist downloads
  --dev                      Development installation mode
  --rebuild                  Force source rebuild
  --go-archive PATH          Local Go toolchain archive
  -v, --verbose              Verbose diagnostics
  -h, --help                 Show this help
EOF
}

# Fail before changing the machine when this distribution release does not carry
# a required package, instead of stopping halfway through the installation.
require_available_packages() {
  local IFS=' ' package version missing=()
  for package in "$@"; do
    version="$(LC_ALL=C apt-cache policy "$package" 2>/dev/null | awk '$1 == "Candidate:" {print $2}')"
    if [[ -z "$version" || "$version" == "(none)" ]]; then
      missing+=("$package")
    elif [[ "$package" == suricata ]] && dpkg --compare-versions "${version#*:}" lt 7; then
      error "This distribution provides Suricata ${version#*:}; SECENTRAL requires 7 or later. Use Debian 13+ or Ubuntu 24.04+, or rerun with --no-suricata."
    fi
  done
  (( ${#missing[@]} == 0 )) || \
    error "Packages not available in this distribution: ${missing[*]}. Use Debian 13+ or Ubuntu 24.04+."
}

# Allow helper functions to be sourced by automated tests without running the
# interactive/system-changing installer body.
if [[ "${SECENTRAL_INSTALLER_LIBRARY_ONLY:-0}" == "1" ]]; then
  return 0 2>/dev/null || exit 0
fi

# ── Argument parsing ──────────────────────────────────────────
while [[ $# -gt 0 ]]; do
  case $1 in
    --mode)
      require_option_value "$1" "$#" "${2:-}"
      MODE="$2"; MODE_SET=true; shift 2 ;;
    --iface)
      require_option_value "$1" "$#" "${2:-}"
      IFACE="$2"; shift 2 ;;
    --wan)
      require_option_value "$1" "$#" "${2:-}"
      WAN_IFACE="$2"; shift 2 ;;
    --lan)
      require_option_value "$1" "$#" "${2:-}"
      LAN_IFACE="$2"; shift 2 ;;
    --wan-address-mode)
      require_option_value "$1" "$#" "${2:-}"
      WAN_ADDRESS_MODE="$2"; NETWORK_PROVISIONING=true; shift 2 ;;
    --wan-address)
      require_option_value "$1" "$#" "${2:-}"
      WAN_IPV4_CIDR="$2"; WAN_ADDRESS_MODE="static"; NETWORK_PROVISIONING=true; shift 2 ;;
    --wan-gateway)
      require_option_value "$1" "$#" "${2:-}"
      WAN_GATEWAY="$2"; NETWORK_PROVISIONING=true; shift 2 ;;
    --lan-address)
      require_option_value "$1" "$#" "${2:-}"
      LAN_IPV4_CIDR="$2"; NETWORK_PROVISIONING=true; shift 2 ;;
    --lan-dhcp)
      require_option_value "$1" "$#" "${2:-}"
      case "${2,,}" in on|yes|sim|true|1) LAN_DHCP_ENABLED=true ;; off|no|nao|não|false|0) LAN_DHCP_ENABLED=false ;; *) error "--lan-dhcp must be on or off" ;; esac
      NETWORK_PROVISIONING=true; shift 2 ;;
    --lan-dhcp-start)
      require_option_value "$1" "$#" "${2:-}"
      LAN_DHCP_START="$2"; NETWORK_PROVISIONING=true; shift 2 ;;
    --lan-dhcp-end)
      require_option_value "$1" "$#" "${2:-}"
      LAN_DHCP_END="$2"; NETWORK_PROVISIONING=true; shift 2 ;;
    --lan-dhcp-dns)
      require_option_value "$1" "$#" "${2:-}"
      LAN_DHCP_DNS="$2"; NETWORK_PROVISIONING=true; shift 2 ;;
    --management-access)
      require_option_value "$1" "$#" "${2:-}"
      MANAGEMENT_ACCESS="$2"; MANAGEMENT_ACCESS_SET=true; shift 2 ;;
    --no-suricata) INSTALL_SURICATA=false; shift ;;
    --no-unbound)  INSTALL_UNBOUND=false; shift ;;
    --no-lynis)    INSTALL_LYNIS=false; shift ;;
    --no-chkrootkit) INSTALL_CHKROOTKIT=false; shift ;;
    --no-wireguard) INSTALL_WIREGUARD=false; shift ;;
    --dns)
      require_option_value "$1" "$#" "${2:-}"
      DNS_PRESET="$2"; shift 2 ;;
    --dns-custom)
      require_option_value "$1" "$#" "${2:-}"
      DNS_CUSTOM_ADDRS="$2"; shift 2 ;;
    --skip-bl)     SKIP_BLOCKLISTS=true; shift ;;
    --dev)         DEV_MODE=true; shift ;;
    --rebuild)     FORCE_REBUILD=true; shift ;;
    -v|--verbose)  VERBOSE=true; shift ;;
    --go-archive)
      require_option_value "$1" "$#" "${2:-}"
      GO_ARCHIVE_OVERRIDE="$2"; shift 2 ;;
    -h|--help) show_installer_help; exit 0 ;;
    --) shift; [[ $# -eq 0 ]] || error "Unexpected positional argument: $1" ;;
    -*) error "Unknown option: $1" ;;
    *) error "Unexpected positional argument: $1" ;;
  esac
done

if [[ "$VERBOSE" == true ]]; then
  info "Verbose diagnostics enabled"
  debug "Installer PID $$ · script ${SCRIPT_DIR}/install.sh"
fi

# Fail before the interactive wizard when the installer is not privileged.
# --help and parser errors above remain available without root.
[[ $EUID -ne 0 ]] && error "Run as root: sudo bash install.sh"

# Interactive Wizard
# Runs when no --mode flag was provided.
run_wizard() {
  [[ ! -t 0 ]] && error "Wizard mode requires an interactive terminal. Use: --mode host|gateway"

  echo -e "\n${BOLD}${BLUE}=== SECENTRAL: Assistente de Instalacao ===${RESET}"
  echo -e "${BOLD}${BLUE}============================================${RESET}\n"

  # [1/5] Mode and interface assignment
  echo -e "${BOLD}[1/5] Modo e interfaces:${RESET}"
  echo "  1) Host    — protege esta máquina (VM, servidor, desktop)"
  echo "  2) Gateway — firewall de borda com WAN e LAN separadas"
  prompt_menu_choice "  Escolha [1]: " 1 2
  if [[ "$PROMPT_RESULT" == "2" ]]; then MODE="gateway"; else MODE="host"; fi

  # Detect available interfaces — strip trailing colon from ip-link output.
  mapfile -t _IFACES < <(ip -o link show | awk '!/lo/ {gsub(/@.*/,"",$2); gsub(/:/,"",$2); print $2}')

  if [[ "$MODE" == "host" ]]; then
    _DEFAULT=$(ip route show default 2>/dev/null | awk '/default/{print $5; exit}')
    echo -e "\n${BOLD}Interface de rede:${RESET}"
    for i in "${!_IFACES[@]}"; do
      _mark=""
      if [[ "${_IFACES[$i]}" == "$_DEFAULT" ]]; then _mark=" (padrão)"; fi
      echo "  $((i+1))) ${_IFACES[$i]}${_mark}"
    done
    [[ ${#_IFACES[@]} -gt 0 ]] || error "Nenhuma interface detectada. Use --iface <nome>"
    _default_index=""
    for i in "${!_IFACES[@]}"; do
      if [[ "${_IFACES[$i]}" == "$_DEFAULT" ]]; then _default_index="$((i+1))"; break; fi
    done
    if [[ -n "$_default_index" ]]; then
      prompt_menu_choice "  Escolha [Enter = ${_DEFAULT}]: " "$_default_index" "${#_IFACES[@]}"
    else
      prompt_menu_choice "  Escolha [1]: " 1 "${#_IFACES[@]}"
    fi
    IFACE="${_IFACES[$((PROMPT_RESULT-1))]}"
  else
    _default_wan=$(ip route show default 2>/dev/null | awk '/default/{print $5; exit}')
    echo -e "\n${BOLD}Interfaces disponíveis:${RESET}"
    for i in "${!_IFACES[@]}"; do
      _iface="${_IFACES[$i]}"
      _addr=$(ip -4 -o addr show dev "$_iface" scope global 2>/dev/null | awk '{print $4}' | paste -sd, -)
      _carrier=$(cat "/sys/class/net/${_iface}/carrier" 2>/dev/null || echo 0)
      [[ -n "$_addr" ]] || _addr="sem IPv4"
      [[ "$_carrier" == "1" ]] && _link="${GREEN}link${RESET}" || _link="${YELLOW}sem link${RESET}"
      # Speed (Mbps) — only meaningful when carrier is up
      _speed=""
      if [[ "$_carrier" == "1" ]]; then
        _spd=$(cat "/sys/class/net/${_iface}/speed" 2>/dev/null || echo "")
        if [[ "$_spd" =~ ^[0-9]+$ && "$_spd" -gt 0 && "$_spd" -lt 1000000 ]]; then
          if [[ "$_spd" -ge 1000 ]]; then _speed=" · $((${_spd}/1000)) Gbps"
          else _speed=" · ${_spd} Mbps"; fi
        fi
      fi
      # Wireless tag
      _wtag=""
      [[ -d "/sys/class/net/${_iface}/wireless" ]] && _wtag=" 📶"
      # Default route marker
      _rtag=""
      [[ "$_iface" == "$_default_wan" ]] && _rtag=" ${BOLD}(rota default)${RESET}"
      echo -e "  $((i+1))) ${BOLD}${_iface}${RESET}${_wtag} — ${_addr}${_speed} · ${_link}${_rtag}"
    done
    [[ ${#_IFACES[@]} -ge 2 ]] || error "Modo Gateway requer pelo menos duas interfaces de rede"
    _wan_default_index=1
    for i in "${!_IFACES[@]}"; do
      [[ "${_IFACES[$i]}" == "$_default_wan" ]] && _wan_default_index="$((i+1))" && break
    done
    echo ""
    prompt_menu_choice "  Interface WAN (uplink/upstream) [${_wan_default_index}]: " "$_wan_default_index" "${#_IFACES[@]}"
    _wan_index="$PROMPT_RESULT"
    WAN_IFACE="${_IFACES[$((_wan_index-1))]}"
    echo -e "  ${GREEN}✓ WAN: ${WAN_IFACE}${RESET}"
    _lan_default_index=1
    if [[ "$_wan_index" == "1" ]]; then _lan_default_index=2; fi
    while true; do
      prompt_menu_choice "  Interface LAN (rede interna) [${_lan_default_index}]: " "$_lan_default_index" "${#_IFACES[@]}"
      LAN_IFACE="${_IFACES[$((PROMPT_RESULT-1))]}"
      [[ "$LAN_IFACE" != "$WAN_IFACE" ]] && break
      warn "WAN e LAN devem usar interfaces diferentes."
    done
    echo -e "  ${GREEN}✓ LAN: ${LAN_IFACE}${RESET}"
    IFACE="$WAN_IFACE"
  fi

  # [2/5] Gateway addressing and initial management reachability.
  if [[ "$MODE" == "gateway" ]]; then
    echo -e "\n${BOLD}[2/5] Provisionamento inicial da rede:${RESET}"
    _wan_observed_cidr=$(ip -4 -o addr show dev "$WAN_IFACE" scope global 2>/dev/null | awk '{print $4; exit}')
    _wan_observed_gateway=$(ip -4 route show default dev "$WAN_IFACE" 2>/dev/null | awk '/default/{print $3; exit}')
    echo "  WAN ${WAN_IFACE}: ${_wan_observed_cidr:-sem IPv4 observado}${_wan_observed_gateway:+ · gateway ${_wan_observed_gateway}}"
    echo "  1) Sistema / DHCP existente — preservar o gerenciador de rede atual (recomendado no primeiro acesso)"
    echo "  2) IPv4 estático — SECENTRAL passa a reconciliar o endereço no boot"
    prompt_menu_choice "  Configuração da WAN [1]: " 1 2
    if [[ "$PROMPT_RESULT" == "2" ]]; then
      WAN_ADDRESS_MODE="static"
      warn "Atenção: alterar o IP da WAN pode encerrar uma sessão SSH/painel ativa nessa interface."
      while true; do
        _default="${_wan_observed_cidr:-}"
        IFS= read -r -p "  IPv4/CIDR da WAN${_default:+ [${_default}]}: " _raw || error "Entrada interativa encerrada inesperadamente"
        WAN_IPV4_CIDR="${_raw:-$_default}"
        secentral_valid_ipv4_cidr "$WAN_IPV4_CIDR" && break
        warn "Informe um prefixo IPv4 válido, por exemplo 203.0.113.2/29."
      done
      while true; do
        _default=""
        if [[ -n "$_wan_observed_gateway" ]] && secentral_valid_gateway_for_cidr "$_wan_observed_gateway" "$WAN_IPV4_CIDR"; then _default="$_wan_observed_gateway"; fi
        IFS= read -r -p "  Gateway IPv4 da WAN${_default:+ [${_default}]}: " _raw || error "Entrada interativa encerrada inesperadamente"
        WAN_GATEWAY="${_raw:-$_default}"
        secentral_valid_gateway_for_cidr "$WAN_GATEWAY" "$WAN_IPV4_CIDR" && break
        warn "O gateway deve ser um host válido dentro da mesma rede e diferente do IP da WAN."
      done
    else
      WAN_ADDRESS_MODE="system"
      WAN_IPV4_CIDR=""
      WAN_GATEWAY=""
    fi

    _lan_observed_cidr=$(ip -4 -o addr show dev "$LAN_IFACE" scope global 2>/dev/null | awk '{print $4; exit}')
    _prior_lan_iface="$(secentral_read_env_value "${CONFIG_DIR}/manager.env" SECENTRAL_INITIAL_LAN_IFACE 2>/dev/null || true)"
    _prior_lan_cidr="$(secentral_read_env_value "${CONFIG_DIR}/manager.env" SECENTRAL_INITIAL_LAN_IPV4 2>/dev/null || true)"
    _lan_default_cidr="192.168.10.1/24"
    if [[ "$_prior_lan_iface" == "$LAN_IFACE" ]] && secentral_valid_ipv4_cidr "$_prior_lan_cidr" 2>/dev/null; then
      _lan_default_cidr="$_prior_lan_cidr"
      info "LAN previamente gerenciada pelo SECENTRAL: ${_lan_default_cidr}"
    elif [[ -n "$_lan_observed_cidr" ]]; then
      info "IPv4 observado atualmente em ${LAN_IFACE}: ${_lan_observed_cidr} (não será adotado automaticamente como LAN)"
    fi
    echo "  O endereço da LAN é o IP do SECENTRAL como gateway (ex: 192.168.10.1/24 → gateway .1, rede .0/24)."
    while true; do
      IFS= read -r -p "  IPv4/CIDR da LAN [${_lan_default_cidr}]: " _raw || error "Entrada interativa encerrada inesperadamente"
      LAN_IPV4_CIDR="${_raw:-$_lan_default_cidr}"
      if ! secentral_valid_ipv4_cidr "$LAN_IPV4_CIDR"; then
        warn "Informe um prefixo IPv4 válido, por exemplo 192.168.10.1/24."
        continue
      fi
      _wan_compare="$WAN_IPV4_CIDR"
      [[ -n "$_wan_compare" ]] || _wan_compare="$_wan_observed_cidr"
      if [[ -n "$_wan_compare" ]] && secentral_ipv4_cidrs_overlap "$LAN_IPV4_CIDR" "$_wan_compare"; then
        warn "A rede LAN não pode sobrepor a rede IPv4 observada/configurada na WAN (${_wan_compare})."
        continue
      fi
      break
    done
    NETWORK_PROVISIONING=true

    prompt_yes_no "  Ativar servidor DHCP inicial na LAN? [S/n]: " yes
    if [[ "$PROMPT_RESULT" == "yes" ]]; then
      LAN_DHCP_ENABLED=true
      if ! IFS=' ' read -r _pool_start _pool_end < <(secentral_suggest_dhcp_pool "$LAN_IPV4_CIDR"); then
        error "A rede LAN ${LAN_IPV4_CIDR} é pequena demais para um pool DHCP automático; escolha uma rede /30 ou maior e desative DHCP, ou use uma rede mais ampla."
      fi
      # Estimate suggested pool size for operator context
      _pool_hint=""
      if _s1=$(printf '%d\n' "$(echo "$_pool_start" | awk -F. '{printf "%d\n", ($1*2^24)+($2*2^16)+($3*2^8)+$4}' 2>/dev/null || echo "")" 2>/dev/null) \
         && _s2=$(printf '%d\n' "$(echo "$_pool_end" | awk -F. '{printf "%d\n", ($1*2^24)+($2*2^16)+($3*2^8)+$4}' 2>/dev/null || echo "")" 2>/dev/null) \
         && [[ "$_s1" =~ ^[0-9]+$ && "$_s2" =~ ^[0-9]+$ && "$_s2" -ge "$_s1" ]]; then
        _pool_hint=" ($((_s2-_s1+1)) IPs disponíveis)"
      fi
      echo "  Pool sugerido: ${_pool_start} – ${_pool_end}${_pool_hint}"
      while true; do
        IFS= read -r -p "  Início do pool DHCP [${_pool_start}]: " _raw || error "Entrada interativa encerrada inesperadamente"
        LAN_DHCP_START="${_raw:-$_pool_start}"
        IFS= read -r -p "  Fim do pool DHCP [${_pool_end}]: " _raw || error "Entrada interativa encerrada inesperadamente"
        LAN_DHCP_END="${_raw:-$_pool_end}"
        secentral_valid_dhcp_pool "$LAN_DHCP_START" "$LAN_DHCP_END" "$LAN_IPV4_CIDR" && break
        warn "O pool deve ficar dentro da LAN, em ordem crescente, sem incluir o endereço do gateway SECENTRAL."
      done
      while true; do
        IFS= read -r -p "  DNS IPv4 externo anunciado pelo DHCP [9.9.9.9,1.1.1.1]: " _raw \
          || error "Entrada interativa encerrada inesperadamente"
        _raw="${_raw:-9.9.9.9,1.1.1.1}"
        if LAN_DHCP_DNS="$(secentral_normalize_ipv4_list "$_raw" 2>/dev/null)"; then
          break
        fi
        warn "Informe ao menos um servidor DNS IPv4 válido para os clientes DHCP."
      done
      info "Dica: após a instalação, ative o Unbound no painel e atualize o DNS do DHCP para apontar ao gateway local."
    else
      LAN_DHCP_ENABLED=false
      LAN_DHCP_START=""; LAN_DHCP_END=""
    fi

    echo -e "\n${BOLD}Acesso inicial ao painel HTTPS:${RESET}"
    echo "  1) Somente LAN — padrão de appliance; reduz exposição administrativa"
    echo "  2) WAN + LAN — útil em laboratório/provisionamento remoto pela rede upstream"
    echo "  A opção WAN permite acesso apenas se a rede upstream encaminhar/alcançar o SECENTRAL; NAT/CGNAT externo continua valendo."
    prompt_menu_choice "  Interfaces permitidas [1]: " 1 2
    [[ "$PROMPT_RESULT" == "2" ]] && MANAGEMENT_ACCESS="wan-lan" || MANAGEMENT_ACCESS="lan"
  else
    echo -e "\n${BOLD}[2/5]${RESET} Provisionamento WAN/LAN não se aplica ao modo Host"
  fi

  # [3/5] Services
  echo -e "\n${BOLD}[3/5] Serviços opcionais:${RESET}"
  prompt_yes_no "  Instalar Suricata IDS/IPS? [S/n]: " yes
  [[ "$PROMPT_RESULT" == "yes" ]] && INSTALL_SURICATA=true || INSTALL_SURICATA=false

  prompt_yes_no "  Instalar Unbound DNS (bloqueio de domínios)? [S/n]: " yes
  [[ "$PROMPT_RESULT" == "yes" ]] && INSTALL_UNBOUND=true || INSTALL_UNBOUND=false

  prompt_yes_no "  Instalar Lynis para auditoria local sob demanda? [S/n]: " yes
  [[ "$PROMPT_RESULT" == "yes" ]] && INSTALL_LYNIS=true || INSTALL_LYNIS=false

  prompt_yes_no "  Instalar chkrootkit para verificação local sob demanda? [S/n]: " yes
  [[ "$PROMPT_RESULT" == "yes" ]] && INSTALL_CHKROOTKIT=true || INSTALL_CHKROOTKIT=false

  prompt_yes_no "  Instalar WireGuard para a VPN gerenciada? [S/n]: " yes
  [[ "$PROMPT_RESULT" == "yes" ]] && INSTALL_WIREGUARD=true || INSTALL_WIREGUARD=false

  if [[ "$MODE" == "gateway" && "$LAN_DHCP_ENABLED" == true && "$INSTALL_UNBOUND" == true ]]; then
    info "O DHCP anunciará ${LAN_DHCP_DNS}; o Unbound será instalado parado e só será ativado pelo operador no painel."
  fi

  # [4/5] DNS upstream
  if [[ "$INSTALL_UNBOUND" == true ]]; then
    echo -e "\n${BOLD}[4/5] Resolvers DNS upstream:${RESET}"
    echo "  1) Quad9 + Cloudflare  — segurança + performance (recomendado)"
    echo "  2) Somente Quad9       — filtragem de malware/phishing"
    echo "  3) Somente Cloudflare  — máxima velocidade"
    echo "  4) Personalizado       — DNS convencional ou DNS-over-TLS"
    prompt_menu_choice "  Escolha [1]: " 1 4
    case "$PROMPT_RESULT" in
      1) DNS_PRESET="quad9-cf" ;;
      2) DNS_PRESET="quad9" ;;
      3) DNS_PRESET="cloudflare" ;;
      4) DNS_PRESET="custom"
         while [[ -z "${DNS_CUSTOM_ADDRS//[[:space:]]/}" ]]; do
           IFS= read -r -p "  Endereço(s), separados por espaço (DNS: 10.0.0.53 | DoT: 9.9.9.9@853#dns.quad9.net): " DNS_CUSTOM_ADDRS \
             || error "Entrada interativa encerrada inesperadamente"
           [[ -n "${DNS_CUSTOM_ADDRS//[[:space:]]/}" ]] || warn "Informe ao menos um endereço de resolver."
         done ;;
    esac
  else
    echo -e "\n${BOLD}[4/5]${RESET} DNS pulado (Unbound desabilitado)"
  fi

  # [5/5] Confirm
  echo -e "\n${BOLD}[5/5] Resumo da instalação:${RESET}"
  echo "  ────────────────────────────────────────"
  echo "  Modo:       $MODE"
  if [[ "$MODE" == "host" ]]; then
    echo "  Interface:  $IFACE"
  else
    echo "  WAN:        $WAN_IFACE · $([[ "$WAN_ADDRESS_MODE" == "static" ]] && echo "$WAN_IPV4_CIDR via $WAN_GATEWAY" || echo "sistema/DHCP existente")"
    echo "  LAN:        $LAN_IFACE · $LAN_IPV4_CIDR"
    echo "  DHCP LAN:   $([[ "$LAN_DHCP_ENABLED" == true ]] && echo "${LAN_DHCP_START} – ${LAN_DHCP_END}" || echo "desativado")"
    if [[ "$LAN_DHCP_ENABLED" == true ]]; then echo "  DNS DHCP:   ${LAN_DHCP_DNS}"; fi
    echo "  Painel:     $([[ "$MANAGEMENT_ACCESS" == "wan-lan" ]] && echo "WAN + LAN" || echo "somente LAN")"
    # Show panel URL using LAN gateway IP
    _panel_ip="${LAN_IPV4_CIDR%/*}"
    if [[ -n "$_panel_ip" ]]; then
      echo -e "  ${BOLD}URL painel:${RESET} https://${_panel_ip}:${MANAGER_PORT}  (aceite o certificado TLS auto-assinado)"
    fi
  fi
  echo "  Suricata:   $INSTALL_SURICATA"
  echo "  Unbound:    $INSTALL_UNBOUND"
  echo "  Lynis:      $INSTALL_LYNIS (sob demanda; sem daemon SECENTRAL)"
  echo "  chkrootkit: $INSTALL_CHKROOTKIT (sob demanda; agendamento da distribuição desativado)"
  echo "  WireGuard:  $INSTALL_WIREGUARD (configuração e ativação somente pelo painel)"
  if [[ "$INSTALL_UNBOUND" == true ]]; then echo "  DNS preset: $DNS_PRESET"; fi
  echo "  ────────────────────────────────────────"
  echo ""
  if [[ "$MODE" == "gateway" && ( "$WAN_ADDRESS_MODE" == "static" || -n "$LAN_IPV4_CIDR" ) ]]; then
    warn "Aplicar endereços pode encerrar uma sessão SSH/Web existente nessa interface. O instalador conclui as etapas críticas antes de ativar o novo estado."
  fi
  echo -e "  ${YELLOW}Pressione Ctrl+C a qualquer momento antes de confirmar para cancelar sem alterações.${RESET}"
  prompt_yes_no "  Confirmar e iniciar instalação? [S/n]: " yes
  if [[ "$PROMPT_RESULT" == "no" ]]; then
    echo "Instalação cancelada."
    exit 0
  fi
}

# ── Banner ────────────────────────────────────────────────────
echo -e "${BOLD}"
cat << 'EOF'
  ____  _____ ____ _____ _   _ _____ ____      _    _     
 / ___|| ____/ ___| ____| \ | |_   _|  _ \    / \  | |    
 \___ \|  _|| |   |  _| |  \| | | | | |_) |  / _ \ | |    
  ___) | |__| |___| |___| |\  | | | |  _ <  / ___ \| |___ 
 |____/|_____\____|_____|_| \_| |_| |_| \_\/_/   \_\_____|

  SECENTRAL — Installer v0.1.0
EOF
echo -e "${RESET}"

# Run wizard if --mode was not explicitly passed
[[ "$MODE_SET" == false ]] && run_wizard

# Keep Host behavior unchanged. Gateway follows appliance posture: management
# is LAN-only unless the operator explicitly opts into WAN+LAN.
if [[ "$MODE_SET" == true && "$MODE" == "gateway" && "$MANAGEMENT_ACCESS_SET" == false ]]; then
  MANAGEMENT_ACCESS="lan"
fi

# ── Validate requested configuration before changing the host ─
secentral_valid_mode "$MODE" || error "Mode must be 'host' or 'gateway'"
secentral_valid_dns_preset "$DNS_PRESET" || error "DNS preset must be one of: quad9-cf, quad9, cloudflare, custom"
secentral_valid_management_access "$MANAGEMENT_ACCESS" || error "Management access must be 'lan' or 'wan-lan'"
secentral_valid_wan_address_mode "$WAN_ADDRESS_MODE" || error "WAN address mode must be 'system' or 'static'"
if [[ "$DNS_PRESET" == "custom" && -z "${DNS_CUSTOM_ADDRS//[[:space:]]/}" ]]; then
  error "Custom DNS profile requires resolver addresses (wizard or --dns-custom)"
fi
if [[ "$DNS_PRESET" != "custom" && -n "${DNS_CUSTOM_ADDRS//[[:space:]]/}" ]]; then
  error "--dns-custom may only be used together with --dns custom"
fi

# ── Auto-detect interfaces ────────────────────────────────────
# For HOST mode: find the default route interface (there's only one)
if [[ "$MODE" == "host" ]]; then
  if [[ "$NETWORK_PROVISIONING" == true ]]; then
    error "WAN/LAN provisioning options are only valid in gateway mode"
  fi
  if [[ -z "$IFACE" ]]; then
    IFACE=$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')
    if [[ -z "$IFACE" ]]; then
      IFACE=$(ip -o link show up 2>/dev/null | awk '!/lo/ {print $2; exit}' | tr -d ':')
    fi
    [[ -z "$IFACE" ]] && error "Could not auto-detect network interface. Use --iface <name>"
  fi
  secentral_valid_interface_name "$IFACE" || error "Host interface name is invalid: ${IFACE}"
  secentral_interface_exists "$IFACE" || error "Host interface does not exist: ${IFACE}"
  info "Host mode — protecting interface: ${BOLD}${IFACE}${RESET}"
  # In host mode, WAN/LAN are not used — set them to empty
  WAN_IFACE=""
  LAN_IFACE=""
fi

# For GATEWAY mode: require explicit interfaces (wizard sets them; CLI flags also work)
if [[ "$MODE" == "gateway" ]]; then
  [[ -z "$WAN_IFACE" ]] && error "Gateway mode requires --wan <iface> (or run without flags for wizard)"
  [[ -z "$LAN_IFACE" ]] && error "Gateway mode requires --lan <iface> (or run without flags for wizard)"
  [[ "$WAN_IFACE" != "$LAN_IFACE" ]] || error "Gateway WAN and LAN interfaces must be different"
  secentral_valid_interface_name "$WAN_IFACE" || error "Gateway WAN interface name is invalid: ${WAN_IFACE}"
  secentral_valid_interface_name "$LAN_IFACE" || error "Gateway LAN interface name is invalid: ${LAN_IFACE}"
  secentral_interface_exists "$WAN_IFACE" || error "Gateway WAN interface does not exist: ${WAN_IFACE}"
  secentral_interface_exists "$LAN_IFACE" || error "Gateway LAN interface does not exist: ${LAN_IFACE}"
  if [[ -d "/sys/class/net/${LAN_IFACE}/wireless" ]]; then
    warn "LAN ${LAN_IFACE} is wireless. SECENTRAL does not configure Wi-Fi association/AP/hostapd; keep only the radio/AP Layer-2 role externally. The active NetworkManager profile must not own LAN IPv4/DHCP/DNS/NAT; use ipv4.method=disabled instead of shared/auto/manual addressing."
  fi

  if [[ "$WAN_ADDRESS_MODE" == "static" ]]; then
    [[ -n "$WAN_IPV4_CIDR" ]] || error "Static WAN mode requires --wan-address CIDR"
    [[ -n "$WAN_GATEWAY" ]] || error "Static WAN mode requires --wan-gateway IP"
    secentral_valid_ipv4_cidr "$WAN_IPV4_CIDR" || error "Invalid WAN IPv4/CIDR: ${WAN_IPV4_CIDR}"
    secentral_valid_gateway_for_cidr "$WAN_GATEWAY" "$WAN_IPV4_CIDR" || error "WAN gateway must be a valid host in ${WAN_IPV4_CIDR}"
    NETWORK_PROVISIONING=true
  elif [[ -n "$WAN_IPV4_CIDR" || -n "$WAN_GATEWAY" ]]; then
    error "--wan-address/--wan-gateway require static WAN mode"
  fi

  if [[ -n "$LAN_IPV4_CIDR" ]]; then
    secentral_valid_ipv4_cidr "$LAN_IPV4_CIDR" || error "Invalid LAN IPv4/CIDR: ${LAN_IPV4_CIDR}"
    NETWORK_PROVISIONING=true
    _wan_compare="$WAN_IPV4_CIDR"
    [[ -n "$_wan_compare" ]] || _wan_compare=$(ip -4 -o addr show dev "$WAN_IFACE" scope global 2>/dev/null | awk '{print $4; exit}')
    if [[ -n "$_wan_compare" ]] && secentral_ipv4_cidrs_overlap "$LAN_IPV4_CIDR" "$_wan_compare"; then
      error "LAN ${LAN_IPV4_CIDR} overlaps WAN ${_wan_compare}"
    fi
  fi
  if [[ "$LAN_DHCP_ENABLED" == true ]]; then
    [[ -n "$LAN_IPV4_CIDR" ]] || error "LAN DHCP requires --lan-address CIDR"
    [[ -n "$LAN_DHCP_START" && -n "$LAN_DHCP_END" ]] || error "LAN DHCP requires --lan-dhcp-start and --lan-dhcp-end"
    secentral_valid_dhcp_pool "$LAN_DHCP_START" "$LAN_DHCP_END" "$LAN_IPV4_CIDR" || error "Invalid LAN DHCP pool for ${LAN_IPV4_CIDR}"
    if [[ -z "${LAN_DHCP_DNS//[[:space:]]/}" ]]; then
      error "Initial LAN DHCP requires --lan-dhcp-dns with one or more external IPv4 DNS servers; Unbound activation is opt-in in the web interface"
    fi
    LAN_DHCP_DNS="$(secentral_normalize_ipv4_list "$LAN_DHCP_DNS" 2>/dev/null)" \
      || error "Invalid --lan-dhcp-dns list: ${LAN_DHCP_DNS}"
    if [[ ",${LAN_DHCP_DNS}," == *",${LAN_IPV4_CIDR%/*},"* ]]; then
      error "Initial DHCP cannot announce the local gateway as DNS while Unbound is opt-in; use external --lan-dhcp-dns values, then activate Unbound and change DHCP DNS from the web interface"
    fi
  elif [[ -n "$LAN_DHCP_START" || -n "$LAN_DHCP_END" || -n "${LAN_DHCP_DNS//[[:space:]]/}" ]]; then
    error "DHCP pool/DNS values were supplied while LAN DHCP is disabled"
  fi

  IFACE="$WAN_IFACE"
  info "Gateway mode — WAN: ${BOLD}${WAN_IFACE}${RESET} LAN: ${BOLD}${LAN_IFACE}${RESET}"
fi

# Management reachability is an explicit provisioning policy. Host mode has
# one interface. Gateway installs default to LAN-only; WAN+LAN requires an
# explicit operator choice for remote/laboratory provisioning.
if [[ "$MODE" == "gateway" ]]; then
  MANAGEMENT_IFACE="$LAN_IFACE"
  if [[ "$MANAGEMENT_ACCESS" == "wan-lan" ]]; then
    MANAGEMENT_IFACES=("$WAN_IFACE" "$LAN_IFACE")
  else
    MANAGEMENT_IFACES=("$LAN_IFACE")
  fi
else
  MANAGEMENT_IFACE="$IFACE"
  MANAGEMENT_IFACES=("$IFACE")
fi

info "Suricata: ${INSTALL_SURICATA} | Unbound: ${INSTALL_UNBOUND} | Lynis: ${INSTALL_LYNIS} | chkrootkit: ${INSTALL_CHKROOTKIT} | WireGuard: ${INSTALL_WIREGUARD} | DNS preset: ${DNS_PRESET}"
debug "Effective mode=${MODE} iface=${IFACE:-none} wan=${WAN_IFACE:-none} lan=${LAN_IFACE:-none}"
debug "Paths: config=${CONFIG_DIR} data=${DATA_DIR} logs=${LOG_DIR} database=${DB_PATH}"
debug "Options: dev=${DEV_MODE} rebuild=${FORCE_REBUILD} skip-downloads=${SKIP_BLOCKLISTS}"

# ── Step 0: Prerequisites ─────────────────────────────────────
step "Checking prerequisites"

# Supported platform contract: Ubuntu and derivatives, plus Debian and
# derivatives. Classify by /etc/os-release ID/ID_LIKE instead of release names
# or codenames so derivatives inherit the correct compatibility path. Ubuntu
# is checked first because Ubuntu itself (and many Ubuntu derivatives) also
# advertises Debian in ID_LIKE.
OS_ID=""
OS_ID_LIKE=""
OS_FAMILY=""
if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_ID="${ID:-}"
  OS_ID_LIKE="${ID_LIKE:-}"
fi
_os_family_tokens=" ${OS_ID,,} ${OS_ID_LIKE,,} "
case "$_os_family_tokens" in
  *" ubuntu "*|*" linuxmint "*)
    OS_FAMILY="ubuntu"
    ;;
  *" debian "*)
    OS_FAMILY="debian"
    ;;
esac
[[ -n "$OS_FAMILY" ]] || error "Unsupported distribution. SECENTRAL supports Ubuntu and derivatives, and Debian and derivatives."
info "Detected supported distribution family: ${OS_FAMILY} (${PRETTY_NAME:-${OS_ID:-unknown}})"
debug "OS compatibility: family=${OS_FAMILY} id=${OS_ID:-unknown} id_like=${OS_ID_LIKE:-none}"
unset _os_family_tokens

# Detect current SSH port(s) for rule metadata and Gateway recovery continuity.
# A machine with no active sshd is normal in isolated Host mode and must never
# make preflight fail under `set -euo pipefail`.
SSH_PORT="$(secentral_detect_ssh_ports)"
if [[ -z "$SSH_PORT" ]]; then
  SSH_PORT="22"
  if [[ "$MODE" == "host" ]]; then
    info "No active sshd detected — Host SSH rule template remains disabled (port 22 metadata only)"
  else
    info "No active sshd detected — using port 22 for the Gateway SSH recovery template"
  fi
else
  info "Detected SSH on port(s): ${SSH_PORT}"
fi
SSH_PORT_CSV=$(printf '%s\n' "$SSH_PORT" | paste -sd, -)

# Refuse to modify the host when the configured management port belongs to a
# different application. Existing SECENTRAL Manager listeners are accepted so
# supported upgrades remain possible.
if ! manager_port_error="$(check_manager_port_available "$LISTEN_ADDR")"; then
  error "$manager_port_error"
fi
debug "Management listen address is available: ${LISTEN_ADDR}"

# Gateway ownership conflicts must fail before APT installs or starts any daemon.
# A NetworkManager shared Hotspot owns L3/DHCP/DNS/NAT itself and therefore
# cannot coexist with a SECENTRAL-owned LAN. The same applies to any process
# already listening on DHCP server UDP/67 when initial LAN DHCP was requested.
if [[ "$MODE" == "gateway" ]]; then
  if command -v nmcli >/dev/null 2>&1 && systemctl is-active --quiet NetworkManager 2>/dev/null; then
    _nm_lan_connection="$(nmcli -g GENERAL.CONNECTION device show "$LAN_IFACE" 2>/dev/null | head -n1 || true)"
    if [[ -n "$_nm_lan_connection" && "$_nm_lan_connection" != "--" ]]; then
      _nm_lan_ipv4_method="$(nmcli -g ipv4.method connection show "$_nm_lan_connection" 2>/dev/null | head -n1 || true)"
      _nm_lan_ipv6_method="$(nmcli -g ipv6.method connection show "$_nm_lan_connection" 2>/dev/null | head -n1 || true)"
      if [[ "$_nm_lan_ipv4_method" == "shared" ]]; then
        error "LAN ${LAN_IFACE} is using NetworkManager ipv4.method=shared (${_nm_lan_connection}). That profile owns DHCP/DNS/NAT and cannot coexist with a SECENTRAL-managed LAN. Set ipv4.method=disabled and rerun the installer."
      fi
      if [[ "$NETWORK_PROVISIONING" == true && -n "$_nm_lan_ipv4_method" && "$_nm_lan_ipv4_method" != "disabled" ]]; then
        error "LAN ${LAN_IFACE} is still L3-managed by NetworkManager (${_nm_lan_connection}, ipv4.method=${_nm_lan_ipv4_method}). SECENTRAL must be the only IPv4 owner of a provisioned LAN. Keep the link/AP in NetworkManager if needed, but set ipv4.method=disabled."
      fi
      if [[ "$NETWORK_PROVISIONING" == true && -n "$_nm_lan_ipv6_method" && "$_nm_lan_ipv6_method" != "disabled" ]]; then
        warn "LAN ${LAN_IFACE} NetworkManager profile has ipv6.method=${_nm_lan_ipv6_method}. SECENTRAL Gateway IPv6 forwarding is intentionally disabled in this stabilization phase; set ipv6.method=disabled for a fully single-owner LAN."
      fi
    fi
  fi

  if [[ "$LAN_DHCP_ENABLED" == true ]] && command -v ss >/dev/null 2>&1; then
    _preflight_dhcp_listener="$(ss -H -lunp 'sport = :67' 2>/dev/null || true)"
    if [[ -n "$_preflight_dhcp_listener" ]]; then
      printf '%s\n' "$_preflight_dhcp_listener" >&2
      error "UDP/67 is already owned by another DHCP server. Resolve the LAN ownership conflict before package installation, then rerun the installer."
    fi
  fi
fi

# Check internet using IP directly (bypass DNS — user's DNS might be different)
if ! curl -sf --max-time 5 --connect-to "::1.1.1.1:" https://cloudflare.com > /dev/null 2>&1; then
  # Fallback: try direct IP
  if ! ping -c1 -W3 1.1.1.1 > /dev/null 2>&1; then
    warn "No internet connectivity — blocklists will not be downloaded"
    SKIP_BLOCKLISTS=true
  fi
fi

ok "Prerequisites checked"

# Record services, firewall, sysctl, DNS and packages before the first change,
# so the uninstaller can give the machine back as it was.
step "Recording the current machine state"
_state_status=0
secentral_state_capture || _state_status=$?
case "$_state_status" in
  0) ok "Previous state recorded in ${SECENTRAL_STATE_DIR}" ;;
  3) warn "SECENTRAL was already installed without a state record; the uninstaller will not be able to restore the original firewall and services" ;;
  *) error "Unable to record the current machine state; nothing was changed" ;;
esac

# Install only non-daemon bootstrap dependencies before source validation. This
# keeps a Go/test failure from creating or starting DNS/IDS/DHCP/firewall units.
step "Installing build prerequisites"
export DEBIAN_FRONTEND=noninteractive
if [[ "$VERBOSE" == true ]]; then
  apt-get update
else
  apt-get update -qq
fi

PACKAGES=(
  nftables
  conntrack
  kmod
  libcap2-bin        # for setcap
  openssl
  python3
  sqlite3
  bind9-dnsutils     # for dig (health check)
  dnsmasq-base        # dnsmasq binary only; SECENTRAL owns its isolated DHCP unit
)

if [[ "$INSTALL_UNBOUND" == true ]]; then
  PACKAGES+=(unbound unbound-anchor dns-root-data dnscrypt-proxy)
fi

if [[ "$INSTALL_SURICATA" == true ]]; then
  PACKAGES+=(suricata suricata-update)
fi

if [[ "$INSTALL_LYNIS" == true ]]; then
  # Lynis is a command-line auditor, not a resident SECENTRAL service. Use the
  # distribution package so APT signature verification and normal OS updates
  # remain the software supply-chain boundary; never curl|bash a privileged tool.
  PACKAGES+=(lynis)
fi

if [[ "$INSTALL_CHKROOTKIT" == true ]]; then
  # chkrootkit is also an on-demand scanner. Install only the signed distro
  # package; SECENTRAL deliberately does not fetch or execute remote installers.
  # APT runs with --no-install-recommends below, while Debian/Ubuntu publish
  # several commands required by chkrootkit only as Recommends. Install the
  # runtime set explicitly so the scanner cannot abort before its first test.
  PACKAGES+=(chkrootkit)
  # Supported Debian/Ubuntu-family releases ship different chkrootkit script
  # generations. Older package revisions can require netstat/egrep directly,
  # while newer Debian patches derive egrep from grep and prefer ss. Because
  # APT runs with --no-install-recommends, install both network tool families
  # explicitly and let the runtime probe validate the package actually present.
  PACKAGES+=(binutils procps iproute2 net-tools)
fi

if [[ "$INSTALL_WIREGUARD" == true ]]; then
  # WireGuard-first VPN backend. The package supplies wg, wg-quick and the
  # systemd template; no tunnel is enabled until an administrator commits a
  # validated configuration through SECENTRAL.
  PACKAGES+=(wireguard-tools)
fi
debug "APT packages: ${PACKAGES[*]}"
require_available_packages "${PACKAGES[@]}"

apt-get install -y --no-install-recommends curl ca-certificates >/dev/null

# Validate the source and produce both binaries before installing packages that
# may create/start system services. A source or test failure must leave DNS,
# DHCP, Suricata and nftables service state untouched.
step "Validating SECENTRAL build"
build_binaries_if_missing

# ── Step 1: System packages ───────────────────────────────────
step "Installing system packages"

# Preserve the resolver file/link exactly before installing Unbound. Debian's
# unbound-resolvconf integration may transiently point the host at 127.0.0.1;
# recovery must be surgical and must never restart all of NetworkManager.
_RESOLV_SNAPSHOT_DIR="$(mktemp -d /tmp/secentral-resolver.XXXXXX)"
if [[ -e /etc/resolv.conf || -L /etc/resolv.conf ]]; then
  cp -a --no-dereference /etc/resolv.conf "${_RESOLV_SNAPSHOT_DIR}/resolv.conf"
fi

# From here on the machine changes: the recorded state is never replaced.
secentral_state_mark_changes_started "${PACKAGES[@]}" curl ca-certificates \
  || error "Unable to update the recorded machine state"

# Track only runtime masks created by this installer so a failed APT transaction
# cannot leave temporary service state behind. Persistent operator overrides in
# /etc/systemd/system are never removed by this cleanup.
_suricata_runtime_mask_created=false
_lynis_service_runtime_mask_created=false
_lynis_timer_runtime_mask_created=false
_chkrootkit_service_runtime_mask_created=false
_chkrootkit_timer_runtime_mask_created=false
cleanup_package_runtime_masks() {
  if [[ "$_suricata_runtime_mask_created" == true ]]; then
    rm -f /run/systemd/system/suricata.service
  fi
  if [[ "$_lynis_service_runtime_mask_created" == true ]]; then
    rm -f /run/systemd/system/lynis.service
  fi
  if [[ "$_lynis_timer_runtime_mask_created" == true ]]; then
    rm -f /run/systemd/system/lynis.timer
  fi
  if [[ "$_chkrootkit_service_runtime_mask_created" == true || "$_chkrootkit_timer_runtime_mask_created" == true ]]; then
    # APT can fail after unpacking unit files. Stop and disable any partially
    # installed chkrootkit scheduler before releasing SECENTRAL's temporary
    # /run masks so a failed install cannot expose an enabled daily scan.
    systemctl stop chkrootkit.timer chkrootkit.service 2>/dev/null || true
    systemctl disable chkrootkit.timer chkrootkit.service 2>/dev/null || true
  fi
  if [[ "$_chkrootkit_service_runtime_mask_created" == true ]]; then
    rm -f /run/systemd/system/chkrootkit.service
  fi
  if [[ "$_chkrootkit_timer_runtime_mask_created" == true ]]; then
    rm -f /run/systemd/system/chkrootkit.timer
  fi
  systemctl daemon-reload 2>/dev/null || true
}

# Debian may auto-start Suricata from package maintainer scripts. Install a
# temporary runtime mask before APT so an unconfigured engine cannot enter a
# restart storm. The normal persistent SECENTRAL mask is installed below.
if [[ "$INSTALL_SURICATA" == true ]]; then
  systemctl stop suricata 2>/dev/null || true
  install -d -o root -g root -m 0755 /run/systemd/system
  if [[ ! -e /etc/systemd/system/suricata.service && ! -L /etc/systemd/system/suricata.service ]]; then
    ln -sfn /dev/null /run/systemd/system/suricata.service
    _suricata_runtime_mask_created=true
    systemctl daemon-reload 2>/dev/null || true
  fi
fi

if [[ "$INSTALL_LYNIS" == true ]]; then
  # Debian's Lynis package can ship both lynis.service and lynis.timer. Mask
  # them only in /run during package installation so maintainer scripts cannot
  # launch a privileged audit before SECENTRAL has enforced its on-demand model.
  systemctl stop lynis.timer lynis.service 2>/dev/null || true
  install -d -o root -g root -m 0755 /run/systemd/system
  if [[ ! -e /etc/systemd/system/lynis.service && ! -L /etc/systemd/system/lynis.service && ! -e /run/systemd/system/lynis.service && ! -L /run/systemd/system/lynis.service ]]; then
    ln -s /dev/null /run/systemd/system/lynis.service
    _lynis_service_runtime_mask_created=true
  fi
  if [[ ! -e /etc/systemd/system/lynis.timer && ! -L /etc/systemd/system/lynis.timer && ! -e /run/systemd/system/lynis.timer && ! -L /run/systemd/system/lynis.timer ]]; then
    ln -s /dev/null /run/systemd/system/lynis.timer
    _lynis_timer_runtime_mask_created=true
  fi
  systemctl daemon-reload 2>/dev/null || true
fi

if [[ "$INSTALL_CHKROOTKIT" == true ]]; then
  # Debian packages can install chkrootkit.service/chkrootkit.timer with a daily
  # runner. Runtime masks prevent maintainer scripts from starting a privileged
  # scan before SECENTRAL has disabled all distro scheduling paths.
  systemctl stop chkrootkit.timer chkrootkit.service 2>/dev/null || true
  install -d -o root -g root -m 0755 /run/systemd/system
  if [[ ! -e /etc/systemd/system/chkrootkit.service && ! -L /etc/systemd/system/chkrootkit.service && ! -e /run/systemd/system/chkrootkit.service && ! -L /run/systemd/system/chkrootkit.service ]]; then
    ln -s /dev/null /run/systemd/system/chkrootkit.service
    _chkrootkit_service_runtime_mask_created=true
  fi
  if [[ ! -e /etc/systemd/system/chkrootkit.timer && ! -L /etc/systemd/system/chkrootkit.timer && ! -e /run/systemd/system/chkrootkit.timer && ! -L /run/systemd/system/chkrootkit.timer ]]; then
    ln -s /dev/null /run/systemd/system/chkrootkit.timer
    _chkrootkit_timer_runtime_mask_created=true
  fi
  systemctl daemon-reload 2>/dev/null || true
fi

_apt_log=$(mktemp /tmp/secentral-apt.XXXXXX)
if ! apt-get install -y --no-install-recommends "${PACKAGES[@]}" >"$_apt_log" 2>&1; then
  cat "$_apt_log" >&2
  rm -f "$_apt_log"
  cleanup_package_runtime_masks
  error "Failed to install required system packages"
fi
if [[ "$VERBOSE" == true ]]; then
  cat "$_apt_log"
else
  grep -E "^(Get|Setting|Unpacking)" "$_apt_log" || true
fi
rm -f "$_apt_log"

if [[ "$INSTALL_LYNIS" == true ]]; then
  # Remove only the temporary masks created above, then enforce the persistent
  # SECENTRAL policy: no scheduled audit and no resident Lynis service.
  if [[ "$_lynis_service_runtime_mask_created" == true ]]; then
    rm -f /run/systemd/system/lynis.service
    _lynis_service_runtime_mask_created=false
  fi
  if [[ "$_lynis_timer_runtime_mask_created" == true ]]; then
    rm -f /run/systemd/system/lynis.timer
    _lynis_timer_runtime_mask_created=false
  fi
  systemctl daemon-reload 2>/dev/null || true
  systemctl stop lynis.timer lynis.service 2>/dev/null || true
  systemctl disable lynis.timer lynis.service 2>/dev/null || true
  systemctl mask lynis.timer >/dev/null 2>&1 || error "Failed to mask lynis.timer"
  systemctl reset-failed lynis.service lynis.timer 2>/dev/null || true

  _lynis_bin=""
  for _candidate in /usr/sbin/lynis /usr/bin/lynis; do
    if [[ -f "$_candidate" && ! -L "$_candidate" ]]; then _lynis_bin="$_candidate"; break; fi
  done
  [[ -n "$_lynis_bin" ]] || error "Lynis package was requested but no trusted distro path was installed"

  _lynis_profile=""
  for _candidate in /etc/lynis/default.prf /usr/share/lynis/default.prf; do
    if [[ -f "$_candidate" && ! -L "$_candidate" ]]; then _lynis_profile="$_candidate"; break; fi
  done
  [[ -n "$_lynis_profile" ]] || error "Lynis package was requested but no trusted distro profile was installed"

  for _lynis_path in "$_lynis_bin" "$_lynis_profile" /usr/share/lynis/include /usr/share/lynis/db; do
    [[ -e "$_lynis_path" && ! -L "$_lynis_path" ]] || error "Lynis runtime path is missing or is a symlink: $_lynis_path"
    _lynis_owner="$(stat -c '%u' "$_lynis_path" 2>/dev/null || true)"
    _lynis_mode="$(stat -c '%a' "$_lynis_path" 2>/dev/null || true)"
    [[ "$_lynis_owner" == "0" ]] || error "Lynis runtime path must be owned by root: $_lynis_path"
    _lynis_perm="${_lynis_mode: -3}"
    [[ "$_lynis_perm" =~ ^[0-7]{3}$ ]] || error "Unable to validate Lynis permissions: $_lynis_path"
    if (( (8#${_lynis_perm} & 8#022) != 0 )); then
      error "Lynis runtime path must not be writable by group/others: $_lynis_path ($_lynis_mode)"
    fi
  done

  _lynis_timer_state="$(systemctl is-enabled lynis.timer 2>/dev/null || true)"
  [[ "$_lynis_timer_state" == masked* ]] || error "lynis.timer must remain masked for SECENTRAL on-demand audits (state: ${_lynis_timer_state:-unknown})"
  if systemctl is-active --quiet lynis.service 2>/dev/null; then
    error "lynis.service is active after installation; refusing an unsafe resident auditor state"
  fi
  ok "Lynis installed securely for on-demand audits — timer masked and service inactive"
fi

if [[ "$INSTALL_CHKROOTKIT" == true ]]; then
  # Replace only runtime masks created by this invocation, then enforce a
  # persistent fail-closed policy. Both unit entry points stay masked because
  # SECENTRAL executes /usr/sbin/chkrootkit directly through the Net-Daemon.
  if [[ "$_chkrootkit_service_runtime_mask_created" == true ]]; then
    rm -f /run/systemd/system/chkrootkit.service
    _chkrootkit_service_runtime_mask_created=false
  fi
  if [[ "$_chkrootkit_timer_runtime_mask_created" == true ]]; then
    rm -f /run/systemd/system/chkrootkit.timer
    _chkrootkit_timer_runtime_mask_created=false
  fi
  systemctl daemon-reload 2>/dev/null || true
  systemctl stop chkrootkit.timer chkrootkit.service 2>/dev/null || true
  systemctl disable chkrootkit.timer chkrootkit.service 2>/dev/null || true
  systemctl mask chkrootkit.timer chkrootkit.service >/dev/null 2>&1 || error "Failed to mask chkrootkit timer/service"
  systemctl reset-failed chkrootkit.service chkrootkit.timer 2>/dev/null || true

  _chkrootkit_bin=/usr/sbin/chkrootkit
  _chkrootkit_runtime=/usr/lib/chkrootkit
  _chkrootkit_config=/etc/chkrootkit/chkrootkit.conf
  for _chkrootkit_path in "$_chkrootkit_bin" "$_chkrootkit_runtime" "$_chkrootkit_config" /etc/chkrootkit; do
    [[ -e "$_chkrootkit_path" && ! -L "$_chkrootkit_path" ]] || error "chkrootkit runtime path is missing or is a symlink: $_chkrootkit_path"
    _chkrootkit_owner="$(stat -c '%u' "$_chkrootkit_path" 2>/dev/null || true)"
    _chkrootkit_mode="$(stat -c '%a' "$_chkrootkit_path" 2>/dev/null || true)"
    [[ "$_chkrootkit_owner" == "0" ]] || error "chkrootkit runtime path must be owned by root: $_chkrootkit_path"
    _chkrootkit_perm="${_chkrootkit_mode: -3}"
    [[ "$_chkrootkit_perm" =~ ^[0-7]{3}$ ]] || error "Unable to validate chkrootkit permissions: $_chkrootkit_path"
    if (( (8#${_chkrootkit_perm} & 8#022) != 0 )); then
      error "chkrootkit runtime path must not be writable by group/others: $_chkrootkit_path ($_chkrootkit_mode)"
    fi
  done
  [[ -f "$_chkrootkit_bin" && -x "$_chkrootkit_bin" ]] || error "chkrootkit package did not install the expected executable"
  [[ -d "$_chkrootkit_runtime" ]] || error "chkrootkit package did not install the expected helper directory"
  [[ -f "$_chkrootkit_config" ]] || error "chkrootkit package did not install the expected configuration file"

  _chkrootkit_trusted_path='/usr/sbin:/usr/bin:/sbin:/bin'
  # Historical superset: the older distro line documents egrep/netstat while
  # newer patches can use grep/xargs and prefer ss. Validate both generations.
  _chkrootkit_required_commands=(awk cut echo egrep grep find head id ls netstat ps sed strings uname xargs)
  _chkrootkit_find_command() {
    local _name="$1" _dir
    local IFS=':'
    for _dir in $_chkrootkit_trusted_path; do
      if [[ -f "${_dir}/${_name}" && -x "${_dir}/${_name}" ]]; then
        printf '%s\n' "${_dir}/${_name}"
        return 0
      fi
    done
    return 1
  }
  for _chkrootkit_command in "${_chkrootkit_required_commands[@]}"; do
    _chkrootkit_find_command "$_chkrootkit_command" >/dev/null || error "chkrootkit required runtime command is unavailable in the trusted PATH: $_chkrootkit_command"
  done
  _chkrootkit_grep_path="$(_chkrootkit_find_command grep)" || error "Unable to resolve chkrootkit grep bootstrap command"
  _chkrootkit_find_path="$(_chkrootkit_find_command find)" || error "Unable to resolve chkrootkit find bootstrap command"
  unset -f _chkrootkit_find_command

  while IFS= read -r -d '' _chkrootkit_helper; do
    [[ ! -L "$_chkrootkit_helper" ]] || error "chkrootkit helper must not be a symlink: $_chkrootkit_helper"
    _chkrootkit_owner="$(stat -c '%u' "$_chkrootkit_helper" 2>/dev/null || true)"
    _chkrootkit_mode="$(stat -c '%a' "$_chkrootkit_helper" 2>/dev/null || true)"
    _chkrootkit_perm="${_chkrootkit_mode: -3}"
    [[ "$_chkrootkit_owner" == "0" && "$_chkrootkit_perm" =~ ^[0-7]{3}$ ]] || error "Unable to validate chkrootkit helper: $_chkrootkit_helper"
    if (( (8#${_chkrootkit_perm} & 8#022) != 0 )); then
      error "chkrootkit helper must not be writable by group/others: $_chkrootkit_helper ($_chkrootkit_mode)"
    fi
  done < <(find -P "$_chkrootkit_runtime" -mindepth 1 -maxdepth 1 -print0)

  _chkrootkit_config_tmp="$(mktemp /etc/chkrootkit/.chkrootkit.conf.secentral.XXXXXX)"
  if ! awk '
    BEGIN { replaced = 0 }
    /^[[:space:]]*RUN_DAILY[[:space:]]*=/ {
      if (!replaced) print "RUN_DAILY=\"false\""
      replaced = 1
      next
    }
    { print }
    END { if (!replaced) print "RUN_DAILY=\"false\"" }
  ' "$_chkrootkit_config" >"$_chkrootkit_config_tmp"; then
    rm -f "$_chkrootkit_config_tmp"
    error "Failed to disable chkrootkit RUN_DAILY"
  fi
  chown root:root "$_chkrootkit_config_tmp"
  chmod 0644 "$_chkrootkit_config_tmp"
  mv -fT "$_chkrootkit_config_tmp" "$_chkrootkit_config"

  _chkrootkit_timer_state="$(systemctl is-enabled chkrootkit.timer 2>/dev/null || true)"
  _chkrootkit_service_state="$(systemctl is-enabled chkrootkit.service 2>/dev/null || true)"
  [[ "$_chkrootkit_timer_state" == masked* ]] || error "chkrootkit.timer must remain masked (state: ${_chkrootkit_timer_state:-unknown})"
  [[ "$_chkrootkit_service_state" == masked* ]] || error "chkrootkit.service must remain masked (state: ${_chkrootkit_service_state:-unknown})"
  if systemctl is-active --quiet chkrootkit.service 2>/dev/null; then
    error "chkrootkit.service is active after installation; refusing an unsafe scheduled scanner state"
  fi
  grep -Eq "^[[:space:]]*RUN_DAILY[[:space:]]*=[[:space:]]*['\"]?(false|no|0)['\"]?[[:space:]]*$" "$_chkrootkit_config" || error "chkrootkit RUN_DAILY must remain disabled"

  # Exercise the real distro script with the same restricted PATH used by the
  # Net-Daemon. Some Debian/Ubuntu-family revisions parse -n before initializing
  # their internal egrep/find variables. Seed only those two variables with
  # executables already resolved inside SECENTRAL's trusted PATH, preserving -n
  # instead of weakening the scan boundary. Exit status alone is not authoritative
  # for older packages, so require a recognizable one-test stream.
  install -d -o root -g root -m 0700 "$PRIVILEGED_DATA_DIR"
  _chkrootkit_probe_dir="$(mktemp -d "$PRIVILEGED_DATA_DIR/chkrootkit-install-probe.XXXXXX")"
  chmod 0700 "$_chkrootkit_probe_dir"
  _chkrootkit_probe_out="$_chkrootkit_probe_dir/stdout"
  _chkrootkit_probe_err="$_chkrootkit_probe_dir/stderr"
  set +e
  (
    cd "$_chkrootkit_runtime"
    env -i \
      PATH="$_chkrootkit_trusted_path" LANG=C LC_ALL=C HOME=/root SHELL=/bin/sh \
      TMPDIR="$_chkrootkit_probe_dir" TMP="$_chkrootkit_probe_dir" TEMP="$_chkrootkit_probe_dir" \
      egrep="$_chkrootkit_grep_path -E" find="$_chkrootkit_find_path" \
      "$_chkrootkit_bin" -n -p "$_chkrootkit_trusted_path" amd \
      >"$_chkrootkit_probe_out" 2>"$_chkrootkit_probe_err"
  )
  _chkrootkit_probe_status=$?
  set -e
  _chkrootkit_probe_ok=false
  if grep -Eq "^(ROOTDIR is|Checking .?amd.?.*\.\.\.)" "$_chkrootkit_probe_out"; then
    _chkrootkit_probe_ok=true
  fi
  if [[ "$_chkrootkit_probe_ok" != true ]]; then
    _chkrootkit_probe_stdout_bytes="$(wc -c <"$_chkrootkit_probe_out" | tr -d '[:space:]')"
    _chkrootkit_probe_stderr_bytes="$(wc -c <"$_chkrootkit_probe_err" | tr -d '[:space:]')"
    if [[ "$_chkrootkit_probe_stdout_bytes" == 0 && "$_chkrootkit_probe_stderr_bytes" -le 64 && "$(tr -d '\r\n' <"$_chkrootkit_probe_err")" == "Invalid fstype: nfs" ]]; then
      rm -rf "$_chkrootkit_probe_dir"
      error "chkrootkit -n bootstrap compatibility failure persisted after trusted grep/find initialization"
    fi
    rm -rf "$_chkrootkit_probe_dir"
    error "chkrootkit bootstrap probe failed (status=$_chkrootkit_probe_status, stdout_bytes=$_chkrootkit_probe_stdout_bytes, stderr_bytes=$_chkrootkit_probe_stderr_bytes)"
  fi
  rm -rf "$_chkrootkit_probe_dir"
  ok "chkrootkit installed securely for on-demand scans — runtime probe passed with -n and trusted bootstrap commands; timer/service masked and RUN_DAILY disabled"
fi

if [[ "$INSTALL_SURICATA" == true ]]; then
  # Replace the pre-install runtime mask immediately with the persistent
  # SECENTRAL policy. Do this before any later preflight can abort so a
  # temporary /run mask is never left behind after package installation.
  rm -f /run/systemd/system/suricata.service
  _suricata_runtime_mask_created=false
  systemctl daemon-reload 2>/dev/null || true
  systemctl stop suricata 2>/dev/null || true
  systemctl disable suricata 2>/dev/null || true
  systemctl mask suricata 2>/dev/null || true
  systemctl reset-failed suricata 2>/dev/null || true
  ok "Suricata MASKED — will NOT auto-start"
fi

# Preserve pre-existing dnsmasq/DHCP services unless they actually conflict
# with SECENTRAL's requested LAN DHCP ownership. The isolated SECENTRAL instance
# runs with port=0, so a distro dnsmasq used only for DNS can coexist safely.
_external_dhcp_listener=""
if command -v ss >/dev/null 2>&1; then
  _external_dhcp_listener="$(ss -H -lunp 'sport = :67' 2>/dev/null || true)"
fi
if [[ -n "$_external_dhcp_listener" ]]; then
  if [[ "$MODE" == "gateway" && "$LAN_DHCP_ENABLED" == true ]]; then
    printf '%s\n' "$_external_dhcp_listener" >&2
    error "UDP/67 is already owned by another DHCP server. SECENTRAL will not disable it automatically; stop/reconfigure the conflicting service or disable initial LAN DHCP, then rerun the installer."
  fi
  warn "An external DHCP listener is already present on UDP/67; preserving it because SECENTRAL LAN DHCP is not being activated."
elif systemctl is-active --quiet dnsmasq 2>/dev/null; then
  info "Existing dnsmasq.service detected without a DHCP/UDP67 conflict; preserving it for coexistence."
fi

# SECENTRAL owns the host firewall exclusively. Existing UFW/firewalld/legacy
# persistence services are stopped, disabled and masked before the nftables
# takeover. No third-party filter/NAT policy is semantically merged into the
# SECENTRAL policy. On an in-place Host upgrade, however, an already active
# SECENTRAL-only ruleset can remain loaded until Manager reconciliation so the
# operator's own SECENTRAL rules do not experience a temporary reset.
_firewall_conflicts=()
_nft_table_count=0
_non_secentral_nft=false
_active_competing_firewall=false
for _fw_service in ufw firewalld netfilter-persistent iptables ip6tables; do
  if systemctl is-active --quiet "${_fw_service}" 2>/dev/null; then
    _active_competing_firewall=true
    _firewall_conflicts+=("${_fw_service}:active")
  elif systemctl is-enabled --quiet "${_fw_service}" 2>/dev/null; then
    _firewall_conflicts+=("${_fw_service}:enabled")
  fi
done
while IFS= read -r _table_line; do
  [[ -n "$_table_line" ]] || continue
  _nft_table_count=$((_nft_table_count + 1))
  case "$_table_line" in
    "table inet secentral"|"table ip secentral_nat") ;;
    *) _firewall_conflicts+=("nftables:non-SECENTRAL-rules"); _non_secentral_nft=true; break ;;
  esac
done < <(nft list tables 2>/dev/null || true)

_PRESERVE_SECENTRAL_HOST_RUNTIME=false
if [[ "$MODE" == "host" && "$_non_secentral_nft" == false && "$_active_competing_firewall" == false && "$_nft_table_count" -gt 0 && -f "$DB_PATH" ]] && command -v sqlite3 >/dev/null 2>&1; then
  _prior_mode="$(secentral_read_env_value "${CONFIG_DIR}/daemon.env" SECENTRAL_MODE 2>/dev/null || true)"
  _prior_iface="$(secentral_read_env_value "${CONFIG_DIR}/daemon.env" SECENTRAL_IFACE 2>/dev/null || true)"
  _seed_state="$(sqlite3 -cmd '.timeout 2000' "$DB_PATH" "SELECT value FROM config WHERE key='firewall_seeded' LIMIT 1;" 2>/dev/null | tr -d '[:space:]"' || true)"
  if [[ "$_prior_mode" == "host" && "$_prior_iface" == "$IFACE" && "$_seed_state" == "true" ]]; then
    _PRESERVE_SECENTRAL_HOST_RUNTIME=true
  fi
fi

if (( ${#_firewall_conflicts[@]} > 0 )); then
  warn "Existing firewall state detected: ${_firewall_conflicts[*]}. SECENTRAL will take exclusive ownership, disable competing firewall services and replace every non-SECENTRAL nftables rule."
  if [[ "$MODE_SET" == false ]]; then
    prompt_yes_no "  Continuar e permitir que o SECENTRAL substitua o firewall atual? [s/N]: " no
    [[ "$PROMPT_RESULT" == "yes" ]] || error "Installation cancelled before SECENTRAL firewall takeover"
  fi
fi
for _fw_service in ufw firewalld netfilter-persistent iptables ip6tables; do
  if systemctl list-unit-files "${_fw_service}.service" --no-legend 2>/dev/null | grep -q "^${_fw_service}\.service"; then
    systemctl stop "${_fw_service}.service" >/dev/null 2>&1       || error "Unable to stop competing firewall service ${_fw_service}.service"
    # Some units are static and legitimately cannot be disabled; masking is the
    # authoritative ownership guard and must succeed.
    systemctl disable "${_fw_service}.service" >/dev/null 2>&1 || true
    systemctl mask "${_fw_service}.service" >/dev/null 2>&1       || error "Unable to mask competing firewall service ${_fw_service}.service"
    if systemctl is-active --quiet "${_fw_service}.service" 2>/dev/null; then
      error "Competing firewall service ${_fw_service}.service is still active after takeover"
    fi
    _fw_enabled_state="$(systemctl is-enabled "${_fw_service}.service" 2>/dev/null || true)"
    [[ "$_fw_enabled_state" == "masked" ]]       || error "Competing firewall service ${_fw_service}.service is not masked after takeover (state=${_fw_enabled_state:-unknown})"
  fi
done
ok "Competing firewall services stopped and masked; SECENTRAL nftables has exclusive policy ownership"

# ── CRITICAL: Stop services NOW but DO NOT touch nftables yet ──
# We stop these to reconfigure them. nftables boot rules are NOT
# applied until AFTER SSH is guaranteed safe.
# Unmask Unbound in case a previous installation masked it. Keep it stopped
# during package/config staging. The Manager enables it later only when initial
# LAN DHCP depends on the local resolver; otherwise DNS remains dashboard opt-in.
if [[ "$INSTALL_UNBOUND" == true ]]; then
  systemctl unmask unbound 2>/dev/null || true
  systemctl stop unbound 2>/dev/null || true
fi

# Disable distro resolver takeover. If package hooks changed resolv.conf to a
# dead 127.0.0.1 endpoint, restore only the exact resolver file/link captured
# before APT. Do not restart NetworkManager: a firewall appliance installer
# must not flap unrelated WAN/LAN state just to repair DNS ownership.
systemctl disable --now unbound-resolvconf.service 2>/dev/null || true
_current_resolv_ns="$(awk '$1=="nameserver" {print $2; exit}' /etc/resolv.conf 2>/dev/null || true)"
if [[ "$_current_resolv_ns" == "127.0.0.1" ]] && ! ss -H -lntup 'sport = :53' 2>/dev/null | grep -Eq '127\.0\.0\.1:53[[:space:]]'; then
  if [[ -e "${_RESOLV_SNAPSHOT_DIR}/resolv.conf" || -L "${_RESOLV_SNAPSHOT_DIR}/resolv.conf" ]]; then
    rm -f /etc/resolv.conf
    cp -a --no-dereference "${_RESOLV_SNAPSHOT_DIR}/resolv.conf" /etc/resolv.conf
    ok "System resolver ownership restored without restarting NetworkManager"
  else
    warn "Unbound package changed the system resolver but no resolv.conf snapshot was available"
  fi
fi
rm -rf "$_RESOLV_SNAPSHOT_DIR"
unset _RESOLV_SNAPSHOT_DIR _current_resolv_ns

if [[ "$INSTALL_UNBOUND" == true ]] && command -v unbound &>/dev/null && unbound -V 2>&1 | grep -q -- '--enable-dnstap'; then
  _UNBOUND_VERSION=$(unbound -V 2>&1 | awk '/^Version / {print $2; exit}')
  if [[ -n "$_UNBOUND_VERSION" ]] && dpkg --compare-versions "$_UNBOUND_VERSION" ge 1.15.0; then
    DNSTAP_ENABLED=true
    RPZ_SIGNAL_NXDOMAIN_RA=true
    ok "Unbound ${_UNBOUND_VERSION} supports exact dnstap RPZ telemetry"
  else
    warn "Unbound ${_UNBOUND_VERSION:-unknown} lacks rpz-signal-nxdomain-ra (requires 1.15.0+) — DNS telemetry will use cache/statistics fallbacks"
  fi
else
  warn "Unbound dnstap support not detected — DNS correlation will use cache/PTR fallbacks"
fi

ok "Packages installed"

# A customized firewall rule is operator policy and must never be overwritten
# just because the Manager default listener changed. Make the resulting access
# boundary explicit before the restrictive runtime policy is re-applied.
if [[ "$MIGRATING_LEGACY_LISTENER" == true && -f "$DB_PATH" ]] && command -v sqlite3 >/dev/null 2>&1; then
  _existing_web_ports="$(sqlite3 "$DB_PATH" "SELECT REPLACE(COALESCE(dst_port,''),' ','') FROM firewall_rules WHERE id='def-web' LIMIT 1;" 2>/dev/null || true)"
  _web_default_migratable="$(sqlite3 "$DB_PATH" "SELECT COUNT(*) FROM firewall_rules WHERE id='def-web' AND created_by='system' AND chain='input' AND protocol='tcp' AND action='pass' AND REPLACE(COALESCE(dst_port,''),' ','') IN ('8080','80,8080','8080,80') AND name IN ('Anti-Lockout: Painel Web','Acesso ao painel web');" 2>/dev/null || true)"
  if [[ -n "$_existing_web_ports" && "$_web_default_migratable" != "1" ]]; then
    warn "Manager listener will migrate from 8080 to ${MANAGER_PORT}, but def-web is customized (${_existing_web_ports}) and will be preserved. Allow ${MANAGER_PORT} in firewall policy or use the configured reverse proxy before relying on remote Web UI access."
  fi
fi

# ── Step 2: User/group and directories ───────────────────────
step "Creating user, group and directories"

if ! getent group "$SECENTRAL_GROUP" > /dev/null; then
  groupadd --system "$SECENTRAL_GROUP"
  ok "Group '$SECENTRAL_GROUP' created"
fi

if ! getent group "$DNSTAP_GROUP" > /dev/null; then
  groupadd --system "$DNSTAP_GROUP"
  ok "Group '$DNSTAP_GROUP' created"
fi

if ! id "$SECENTRAL_USER" &>/dev/null; then
  useradd --system --gid "$SECENTRAL_GROUP" \
    --home-dir "$DATA_DIR" \
    --no-create-home \
    --shell /usr/sbin/nologin \
    --comment "SECENTRAL daemon user" \
    "$SECENTRAL_USER"
  ok "User '$SECENTRAL_USER' created"
fi

usermod -a -G "$DNSTAP_GROUP" "$SECENTRAL_USER"
if [[ "$INSTALL_UNBOUND" == true ]] && id unbound &>/dev/null; then
  usermod -a -G "$DNSTAP_GROUP" unbound
  configure_unbound_systemd_access
fi

# Directories. Configuration and privileged state must not be replaceable by
# the unprivileged Manager account. Runtime database/telemetry data remains
# writable only in the dedicated data and log trees.
install -d -o root -g "$SECENTRAL_GROUP" -m 0750 "$CONFIG_DIR"
# dnsmasq drops privileges before opening its lease database. The dedicated
# DHCP directory is owned by dnsmasq, but it also needs execute-only traversal
# through /var/lib/secentral. 0751 does not permit directory listing and the
# child permissions continue to protect the Manager database and blocklists.
install -d -o "$SECENTRAL_USER" -g "$SECENTRAL_GROUP" -m 0751 "$DATA_DIR"
install -d -o "$SECENTRAL_USER" -g "$SECENTRAL_GROUP" -m 0750 "$LOG_DIR"
install -d -o root -g root -m 0700 "$PRIVILEGED_DATA_DIR"
install -d -o "$SECENTRAL_USER" -g "$SECENTRAL_GROUP" -m 0750 "${DATA_DIR}/blocklist"
install -d -o dnsmasq -g "$SECENTRAL_GROUP" -m 0750 "${DATA_DIR}/dhcp"
DHCP_LEASE_PATH="${DATA_DIR}/dhcp/dnsmasq.leases"
if [[ -L "$DHCP_LEASE_PATH" ]]; then
  error "DHCP lease path ${DHCP_LEASE_PATH} must not be a symbolic link"
elif [[ -e "$DHCP_LEASE_PATH" && ! -f "$DHCP_LEASE_PATH" ]]; then
  error "DHCP lease path ${DHCP_LEASE_PATH} must be a regular file"
elif [[ ! -e "$DHCP_LEASE_PATH" ]]; then
  install -o dnsmasq -g "$SECENTRAL_GROUP" -m 0640 /dev/null "$DHCP_LEASE_PATH"
else
  chown "dnsmasq:${SECENTRAL_GROUP}" "$DHCP_LEASE_PATH"
  chmod 0640 "$DHCP_LEASE_PATH"
fi
if command -v runuser >/dev/null 2>&1 && id dnsmasq >/dev/null 2>&1; then
  runuser -u dnsmasq -- test -w "${DATA_DIR}/dhcp" \
    || error "dnsmasq cannot traverse/write ${DATA_DIR}/dhcp; DHCP lease state would fail at runtime"
  runuser -u dnsmasq -- test -w "$DHCP_LEASE_PATH" \
    || error "dnsmasq cannot write ${DHCP_LEASE_PATH}; repair ownership before enabling DHCP"
fi
configure_dnsmasq_apparmor
# Older development builds generated an executable nftables fragment here.
# IP feeds are now maintained as a canonical CIDR snapshot under /var/lib and
# installed into the kernel through Netlink, so the fragment must not survive
# an upgrade and be mistaken for active policy.
rm -f /etc/secentral/blocklist-ips.nft

if [[ "$INSTALL_UNBOUND" == true ]]; then
  mkdir -p /etc/unbound/unbound.conf.d
  chmod 755 /etc/unbound/unbound.conf.d 2>/dev/null || true
fi

ok "Directories and permissions set"

configure_runtime_sysctls

# ── Step 3: Install binaries ──────────────────────────────────
step "Installing SECENTRAL binaries"

BINARY_MANAGER="${SCRIPT_DIR}/../dist/secentral-manager"
BINARY_DAEMON="${SCRIPT_DIR}/../dist/secentral-netdaemon"
[[ -x "$BINARY_MANAGER" ]] || error "Manager binary is missing after build"
[[ -x "$BINARY_DAEMON"  ]] || error "Netdaemon binary is missing after build"

install -o root -g "$SECENTRAL_GROUP" -m 750 "$BINARY_MANAGER" "${INSTALL_DIR}/secentral-manager"
install -o root -g root -m 750 "$BINARY_DAEMON" "${INSTALL_DIR}/secentral-netdaemon"
install -o root -g root -m 755 "${SCRIPT_DIR}/../scripts/doctor.sh" /usr/local/sbin/secentral-doctor
install -o root -g root -m 755 "${SCRIPT_DIR}/uninstall.sh" /usr/local/sbin/secentral-uninstall
install -d -o root -g root -m 0755 /usr/local/lib/secentral
install -o root -g root -m 644 "${SCRIPT_DIR}/lib/state.sh" /usr/local/lib/secentral/state.sh

# The Net-Daemon is launched only by its root systemd unit. File capabilities
# would let any account able to execute the binary acquire network privileges,
# so explicitly remove stale capabilities left by older development builds.
setcap -r "${INSTALL_DIR}/secentral-netdaemon" 2>/dev/null || true
[[ -z "$(getcap "${INSTALL_DIR}/secentral-netdaemon")" ]] \
  || error "Unexpected file capabilities remain on secentral-netdaemon"
ok "Net-Daemon installed root-only without file capabilities"

# ── Step 4: Generate secrets ─────────────────────────────────
step "Generating secrets"

JWT_SECRET=$(openssl rand -hex 32)
ADMIN_PASS=$(openssl rand -base64 12)

# ── Step 5: Write environment files ──────────────────────────
step "Writing configuration files"

# ── daemon.env ──────────────────────────────────────────────
if [[ "$MODE" == "host" ]]; then
cat > "${CONFIG_DIR}/daemon.env" << EOF
# SECENTRAL Net-Daemon environment (HOST mode)
SECENTRAL_SOCKET=/run/secentral/fw-daemon.sock
SECENTRAL_DB_PATH=${DB_PATH}
SECENTRAL_SOCKET_GID=$(getent group "$SECENTRAL_GROUP" | cut -d: -f3)
SECENTRAL_MANAGER_UID=$(id -u "$SECENTRAL_USER")
SECENTRAL_MODE_SYSCTL=/etc/sysctl.d/99-secentral.conf
SECENTRAL_PRIVILEGED_STATE_DIR=${PRIVILEGED_DATA_DIR}
SECENTRAL_MODE=host
SECENTRAL_IFACE=${IFACE}
SECENTRAL_UNBOUND_RPZ_ZONE=${UNBOUND_RPZ_ZONE}
SECENTRAL_UNBOUND_RPZ_NAME=${UNBOUND_RPZ_NAME}
SECENTRAL_BLOCKLIST_SNAPSHOT=${DATA_DIR}/blocklist-domain-count
SECENTRAL_IP_BLOCKLIST_STATE=${DATA_DIR}/blocklist/ip-cidrs.txt
SECENTRAL_BLOCKLIST_SOURCE_CACHE=${DATA_DIR}/blocklist/cache
SECENTRAL_BLOCKLIST_MAX_DOWNLOAD_MIB=128
SECENTRAL_BLOCKLIST_MAX_SOURCE_RULES=2000000
SECENTRAL_BLOCKLIST_MAX_SOURCE_RPZ_RECORDS=2500000
SECENTRAL_BLOCKLIST_MAX_AGGREGATE_RULES=3000000
SECENTRAL_BLOCKLIST_MAX_RPZ_RECORDS=6000000
SECENTRAL_DHCP_CONFIG=${CONFIG_DIR}/dnsmasq-dhcp.conf
SECENTRAL_DHCP_LEASES=${DATA_DIR}/dhcp/dnsmasq.leases
SECENTRAL_RECOVERY_NFTABLES=${RECOVERY_NFTABLES_PATH}
SECENTRAL_RECOVERY_SSH_PORTS=$(systemd_env_quote "$SSH_PORT_CSV")
SECENTRAL_RECOVERY_LAN_DHCP=false
SECENTRAL_MANAGER_PORT=${MANAGER_PORT}
EOF
else
cat > "${CONFIG_DIR}/daemon.env" << EOF
# SECENTRAL Net-Daemon environment (GATEWAY mode)
SECENTRAL_SOCKET=/run/secentral/fw-daemon.sock
SECENTRAL_DB_PATH=${DB_PATH}
SECENTRAL_SOCKET_GID=$(getent group "$SECENTRAL_GROUP" | cut -d: -f3)
SECENTRAL_MANAGER_UID=$(id -u "$SECENTRAL_USER")
SECENTRAL_MODE_SYSCTL=/etc/sysctl.d/99-secentral.conf
SECENTRAL_PRIVILEGED_STATE_DIR=${PRIVILEGED_DATA_DIR}
SECENTRAL_MODE=gateway
SECENTRAL_WAN_IFACE=${WAN_IFACE}
SECENTRAL_LAN_IFACE=${LAN_IFACE}
SECENTRAL_UNBOUND_RPZ_ZONE=${UNBOUND_RPZ_ZONE}
SECENTRAL_UNBOUND_RPZ_NAME=${UNBOUND_RPZ_NAME}
SECENTRAL_BLOCKLIST_SNAPSHOT=${DATA_DIR}/blocklist-domain-count
SECENTRAL_IP_BLOCKLIST_STATE=${DATA_DIR}/blocklist/ip-cidrs.txt
SECENTRAL_BLOCKLIST_SOURCE_CACHE=${DATA_DIR}/blocklist/cache
SECENTRAL_BLOCKLIST_MAX_DOWNLOAD_MIB=128
SECENTRAL_BLOCKLIST_MAX_SOURCE_RULES=2000000
SECENTRAL_BLOCKLIST_MAX_SOURCE_RPZ_RECORDS=2500000
SECENTRAL_BLOCKLIST_MAX_AGGREGATE_RULES=3000000
SECENTRAL_BLOCKLIST_MAX_RPZ_RECORDS=6000000
SECENTRAL_DHCP_CONFIG=${CONFIG_DIR}/dnsmasq-dhcp.conf
SECENTRAL_DHCP_LEASES=${DATA_DIR}/dhcp/dnsmasq.leases
SECENTRAL_RECOVERY_NFTABLES=${RECOVERY_NFTABLES_PATH}
SECENTRAL_RECOVERY_SSH_PORTS=$(systemd_env_quote "$SSH_PORT_CSV")
SECENTRAL_RECOVERY_LAN_DHCP=${LAN_DHCP_ENABLED}
SECENTRAL_MANAGER_PORT=${MANAGER_PORT}
EOF
fi
chmod 640 "${CONFIG_DIR}/daemon.env"
chown "root:${SECENTRAL_GROUP}" "${CONFIG_DIR}/daemon.env"

# ── Local TLS certificate for the management interface ───────
TLS_DIR="${CONFIG_DIR}/tls"
TLS_CERT="${TLS_DIR}/server.crt"
TLS_KEY="${TLS_DIR}/server.key"
# Source TLS material is root-only at rest. systemd LoadCredential= copies it
# into the Manager's private runtime credential directory at service start.
install -d -o root -g root -m 0700 "$TLS_DIR"
if [[ ! -e "$TLS_CERT" && ! -e "$TLS_KEY" ]]; then
  tls_hostname="$(hostname -s 2>/dev/null || echo secentral)"
  tls_san="DNS:${tls_hostname},DNS:${tls_hostname}.local,IP:127.0.0.1,IP:::1"
  declare -A _tls_seen_ips=(["127.0.0.1"]=1 ["::1"]=1)
  while IFS= read -r tls_ip; do
    [[ -n "$tls_ip" ]] || continue
    [[ -n "${_tls_seen_ips[$tls_ip]:-}" ]] && continue
    _tls_seen_ips["$tls_ip"]=1
    tls_san+=",IP:${tls_ip}"
  done < <({
    hostname -I 2>/dev/null | tr ' ' '\n'
    [[ -n "$WAN_IPV4_CIDR" ]] && printf '%s\n' "${WAN_IPV4_CIDR%/*}"
    [[ -n "$LAN_IPV4_CIDR" ]] && printf '%s\n' "${LAN_IPV4_CIDR%/*}"
  } | sed '/^$/d' | sort -u)
  openssl req -x509 -newkey rsa:3072 -sha256 -noenc -days 825 \
    -keyout "$TLS_KEY" -out "$TLS_CERT" \
    -subj "/CN=${tls_hostname}" \
    -addext "subjectAltName=${tls_san}" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
    -addext "extendedKeyUsage=serverAuth" >/dev/null 2>&1 \
    || error "Failed to generate the local TLS certificate"
  ok "Local self-signed TLS certificate generated"
elif [[ ! -s "$TLS_CERT" || ! -s "$TLS_KEY" ]]; then
  error "Incomplete TLS material in ${TLS_DIR}: both server.crt and server.key are required; refusing to overwrite operator material"
fi

secentral_tls_pair_valid "$TLS_CERT" "$TLS_KEY" \
  || error "Existing TLS certificate/key are invalid, expired, encrypted, or do not match; refusing to start with unsafe TLS material"
chown root:root "$TLS_CERT" "$TLS_KEY"
chmod 0644 "$TLS_CERT"
chmod 0600 "$TLS_KEY"
if secentral_tls_expires_within "$TLS_CERT" 2592000; then
  warn "Management TLS certificate expires within 30 days; replace it before expiry"
fi

# ── manager.env ─────────────────────────────────────────────
cat > "${CONFIG_DIR}/manager.env" << EOF
# SECENTRAL Manager API environment
SECENTRAL_JWT_SECRET=${JWT_SECRET}
SECENTRAL_DAEMON_SOCKET=/run/secentral/fw-daemon.sock
SECENTRAL_LISTEN=${LISTEN_ADDR}
SECENTRAL_DB_PATH=${DB_PATH}
SECENTRAL_DNSTAP_ENABLED=${DNSTAP_ENABLED}
SECENTRAL_DNSTAP_SOCKET=${DNSTAP_SOCKET}
SECENTRAL_DNSTAP_GID=$(getent group "$DNSTAP_GROUP" | cut -d: -f3)
SECENTRAL_INITIAL_ADMIN_PASSWORD=$(systemd_env_quote "$ADMIN_PASS")
SECENTRAL_INITIAL_DNS_PROFILE=$(systemd_env_quote "$DNS_PRESET")
SECENTRAL_INITIAL_DNS_CUSTOM=$(systemd_env_quote "$DNS_CUSTOM_ADDRS")
SECENTRAL_INITIAL_SSH_PORTS=$(systemd_env_quote "$SSH_PORT_CSV")
SECENTRAL_INITIAL_MODE=$(systemd_env_quote "$MODE")
SECENTRAL_INITIAL_HOST_IFACE=$(systemd_env_quote "${IFACE:-}")
SECENTRAL_INITIAL_WAN_IFACE=$(systemd_env_quote "${WAN_IFACE:-}")
SECENTRAL_INITIAL_LAN_IFACE=$(systemd_env_quote "${LAN_IFACE:-}")
SECENTRAL_INITIAL_NETWORK_PROVISIONING=${NETWORK_PROVISIONING}
SECENTRAL_INITIAL_WAN_ADDRESS_MODE=$(systemd_env_quote "${WAN_ADDRESS_MODE}")
SECENTRAL_INITIAL_WAN_IPV4=$(systemd_env_quote "${WAN_IPV4_CIDR}")
SECENTRAL_INITIAL_WAN_GATEWAY=$(systemd_env_quote "${WAN_GATEWAY}")
SECENTRAL_INITIAL_LAN_IPV4=$(systemd_env_quote "${LAN_IPV4_CIDR}")
SECENTRAL_INITIAL_LAN_DHCP_ENABLED=${LAN_DHCP_ENABLED}
SECENTRAL_INITIAL_LAN_DHCP_START=$(systemd_env_quote "${LAN_DHCP_START}")
SECENTRAL_INITIAL_LAN_DHCP_END=$(systemd_env_quote "${LAN_DHCP_END}")
SECENTRAL_INITIAL_LAN_DHCP_DNS=$(systemd_env_quote "${LAN_DHCP_DNS}")
SECENTRAL_INITIAL_UNBOUND_AUTOSTART=${UNBOUND_AUTOSTART}
SECENTRAL_INITIAL_MANAGEMENT_ACCESS=$(systemd_env_quote "${MANAGEMENT_ACCESS}")
EOF
chmod 640 "${CONFIG_DIR}/manager.env"
chown "root:${SECENTRAL_GROUP}" "${CONFIG_DIR}/manager.env"

ok "Environment files written"

# ── Step 6: Configure nftables ────────────────────────────────
step "Configuring nftables"

# Gateway commissioning retains its explicit management recovery channels. A
# fresh Host install is isolated: SSH and remote Manager access are not opened
# by the installer. Once the Manager has applied a confirmed SECENTRAL policy,
# the Net-Daemon synchronizes only management openings that actually exist in
# that desired state into the fail-closed recovery file.
SSH_RULES=""
MANAGER_RECOVERY_RULES=""
ICMP_RECOVERY_RULES=""
if [[ "$MODE" == "gateway" ]]; then
  for iface in "${MANAGEMENT_IFACES[@]}"; do
    for port in $SSH_PORT; do
      SSH_RULES="${SSH_RULES}    iifname \"${iface}\" tcp dport ${port} counter accept  # recovery SSH continuity\n"
    done
    MANAGER_RECOVERY_RULES="${MANAGER_RECOVERY_RULES}    iifname \"${iface}\" tcp dport ${MANAGER_PORT} counter accept  # recovery Manager continuity\n"
  done
  ICMP_RECOVERY_RULES="    ip protocol icmp counter accept\n    ip6 nexthdr icmpv6 counter accept\n"
fi

DHCP_RECOVERY_RULES=""
IPV6_CONTROL_RULES=""
if [[ "$MODE" == "gateway" ]]; then
  DHCP_RECOVERY_RULES="${DHCP_RECOVERY_RULES}    iifname \"${WAN_IFACE}\" udp sport 67 udp dport 68 counter accept  # WAN DHCPv4 client\n"
  if [[ "$LAN_DHCP_ENABLED" == true ]]; then
    DHCP_RECOVERY_RULES="${DHCP_RECOVERY_RULES}    iifname \"${LAN_IFACE}\" udp sport 68 udp dport 67 counter accept  # LAN DHCPv4 server\n"
  fi
else
  IPV6_CONTROL_RULES="    iifname \"${IFACE}\" icmpv6 type { 1, 2, 3, 4, 134, 135, 136 } counter accept  # essential Host IPv6 control\n"
  DHCP_RECOVERY_RULES="${DHCP_RECOVERY_RULES}    iifname \"${IFACE}\" udp sport 67 udp dport 68 counter accept  # Host DHCPv4 client\n"
  DHCP_RECOVERY_RULES="${DHCP_RECOVERY_RULES}    iifname \"${IFACE}\" udp sport 547 udp dport 546 counter accept  # Host DHCPv6 client\n"
fi

# Generate both policies under /run first. Nothing is applied or made
# persistent until nftables has parsed both files successfully.
RECOVERY_BOOTSTRAP="$(mktemp /run/secentral-recovery-bootstrap.XXXXXX.nft)"
INSTALL_BOOTSTRAP="$(mktemp /run/secentral-install-bootstrap.XXXXXX.nft)"
trap 'rm -f "${RECOVERY_BOOTSTRAP:-}" "${INSTALL_BOOTSTRAP:-}"' EXIT

cat > "$RECOVERY_BOOTSTRAP" << NFTEOF
#!/usr/sbin/nft -f
# SECENTRAL recovery bootstrap — loaded before Manager reconciliation.
# Input/forward stay default-DROP; only the detected administrative endpoints
# and required DHCP control traffic remain reachable until reconciliation.

flush ruleset

table inet secentral {
  chain input {
    type filter hook input priority 0; policy drop;

    iif lo counter accept
    ct state invalid counter drop
    ct state established,related counter accept

$(echo -e "$ICMP_RECOVERY_RULES")
$(echo -e "$SSH_RULES")
$(echo -e "$MANAGER_RECOVERY_RULES")
$(echo -e "$IPV6_CONTROL_RULES")
$(echo -e "$DHCP_RECOVERY_RULES")
  }

  chain output {
    type filter hook output priority 0; policy accept;
  }

  chain forward {
    type filter hook forward priority 0; policy drop;
  }

  chain ips_input {
    type filter hook input priority 10; policy accept;
  }

  chain ips_output {
    type filter hook output priority 10; policy accept;
  }

  chain ips_forward {
    type filter hook forward priority 10; policy accept;
  }
}
NFTEOF
chmod 0600 "$RECOVERY_BOOTSTRAP"

# Apply a separate temporary runtime policy until Manager seeds/reconciles
# SQLite. Gateway commissioning keeps its selected administration path; Host
# remains isolated and therefore intentionally disconnects remote administration.
cat > "$INSTALL_BOOTSTRAP" << NFTEOF
#!/usr/sbin/nft -f
flush ruleset

table inet secentral {
  chain input {
    type filter hook input priority 0; policy drop;
    iif lo counter accept
    ct state invalid counter drop
    ct state established,related counter accept
$(echo -e "$ICMP_RECOVERY_RULES")
$(echo -e "$SSH_RULES")
$(echo -e "$MANAGER_RECOVERY_RULES")
$(echo -e "$IPV6_CONTROL_RULES")
$(echo -e "$DHCP_RECOVERY_RULES")
  }

  chain output {
    type filter hook output priority 0; policy accept;
  }

  chain forward {
    type filter hook forward priority 0; policy drop;
  }
}
NFTEOF
chmod 0600 "$INSTALL_BOOTSTRAP"

if ! nft --check --file "$RECOVERY_BOOTSTRAP"; then
  error "Generated persistent recovery ruleset failed nftables validation"
fi
if ! nft --check --file "$INSTALL_BOOTSTRAP"; then
  error "Generated temporary installation ruleset failed nftables validation"
fi
ok "Generated nftables rulesets passed nft --check"

# Keep the mutable recovery/LKG policy in the root-only privileged state tree.
# /etc is read-only inside the Net-Daemon sandbox, so /etc/nftables.conf is a
# static loader rather than a runtime mutation target. During an in-place Host
# upgrade, retain an already valid recovery/LKG file until Net-Daemon rewrites
# it from the persisted SECENTRAL desired state.
if [[ "$_PRESERVE_SECENTRAL_HOST_RUNTIME" == true && -f "$RECOVERY_NFTABLES_PATH" ]] && nft --check --file "$RECOVERY_NFTABLES_PATH" >/dev/null 2>&1; then
  ok "Existing SECENTRAL Host recovery/LKG policy preserved during upgrade"
else
  install -o root -g root -m 0600 "$RECOVERY_BOOTSTRAP" "$RECOVERY_NFTABLES_PATH"
fi
NFTABLES_LOADER="$(mktemp /run/secentral-nftables-loader.XXXXXX.nft)"
trap 'rm -f "${RECOVERY_BOOTSTRAP:-}" "${INSTALL_BOOTSTRAP:-}" "${NFTABLES_LOADER:-}"' EXIT
cat > "$NFTABLES_LOADER" << NFTEOF
#!/usr/sbin/nft -f
# SECENTRAL static nftables loader. The mutable fail-closed recovery/LKG policy
# is synchronized atomically by secentral-netdaemon in root-only state.
include "${RECOVERY_NFTABLES_PATH}"
NFTEOF
chmod 0600 "$NFTABLES_LOADER"
if ! nft --check --file "$NFTABLES_LOADER"; then
  error "Generated nftables recovery loader failed validation"
fi
install -o root -g root -m 0644 "$NFTABLES_LOADER" /etc/nftables.conf

# Only after both persistent artifacts validate may the installer touch the
# active ruleset. A fresh install or any takeover of non-SECENTRAL nftables
# state receives the isolated bootstrap. A same-interface Host upgrade keeps
# its already active SECENTRAL-only rules until Manager reconciliation, which
# preserves explicitly opened SECENTRAL services without importing third-party
# policy.
if [[ "$_PRESERVE_SECENTRAL_HOST_RUNTIME" == true ]]; then
  ok "Existing SECENTRAL Host ruleset kept active until desired-state reconciliation"
else
  nft --file "$INSTALL_BOOTSTRAP"
  if [[ "$MODE" == "host" ]]; then
    ok "Temporary Host firewall applied (input DROP; no SSH/WebUI/diagnostic-ICMP exposure)"
  else
    ok "Temporary Gateway firewall applied (input DROP with selected SSH/Manager continuity)"
  fi
fi

# Enable persistence for the next boot, but do not start/restart nftables here:
# that would replace the temporary installation policy with the fail-closed
# recovery guard before the Manager has reconciled its desired state.
systemctl enable nftables
ok "Persistent nftables recovery guard installed (static loader + atomic privileged LKG)"

# ── Step 7: Configure Unbound DNS ────────────────────────────────────────────
if [[ "$INSTALL_UNBOUND" == true ]]; then
  step "Configuring Unbound DNS (dynamic hardware profile)"

  # ── Hardware detection ───────────────────────────────────────────────────────
  CPU_CORES=$(nproc 2>/dev/null || echo 2)

  # Slabs = smallest power-of-2 >= CPU_CORES (reduces lock contention)
  SLABS=$(python3 -c "
import math, sys
c = int(sys.argv[1])
print(2 ** math.ceil(math.log2(max(c, 1))))
" "$CPU_CORES" 2>/dev/null || echo 4)

  # RAM: allocate 15% to Unbound cache (msg = 1/3, rrset = 2/3)
  TOTAL_RAM_MB=$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo 2>/dev/null || echo 512)
  _BUDGET=$(( TOTAL_RAM_MB * 15 / 100 ))
  MSG_CACHE_MB=$(( _BUDGET / 3  < 16 ? 16  : _BUDGET / 3  ))
  RRSET_CACHE_MB=$(( _BUDGET * 2 / 3 < 32 ? 32 : _BUDGET * 2 / 3 ))

  # IPv6 availability
  if ip -6 addr show scope global 2>/dev/null | grep -q inet6; then
    DO_IP6="yes"
    _IPV6_IFACE_LINE="    interface: ::1"
    _IPV6_AC="    access-control: ::0/0 refuse\n    access-control: ::1/128 allow"
  else
    DO_IP6="no"
    _IPV6_IFACE_LINE=""
    _IPV6_AC=""
  fi

  # LAN interface (gateway mode)
  _LAN_IFACE_LINE=""
  _LAN_AC_LINE=""
  if [[ "$MODE" == "gateway" ]] && ip addr show "$LAN_IFACE" &>/dev/null; then
    # If the provisioning wizard selected a SECENTRAL-managed LAN address,
    # generate Unbound for that desired address even before the Manager has
    # reconciled it. Otherwise preserve the address currently owned by the OS.
    if [[ -n "$LAN_IPV4_CIDR" ]]; then
      _LAN_NET="$LAN_IPV4_CIDR"
      _LAN_IP="${LAN_IPV4_CIDR%/*}"
    else
      _LAN_NET=$(ip -4 -o addr show dev "$LAN_IFACE" scope global 2>/dev/null | awk '{print $4; exit}')
      _LAN_IP="${_LAN_NET%/*}"
    fi
    if [[ -n "$_LAN_IP" && -n "$_LAN_NET" ]]; then
      _LAN_IFACE_LINE="    interface: ${_LAN_IP}"
      _LAN_AC_LINE="    access-control: ${_LAN_NET} allow"
    fi
  fi

  info "Unbound: ${CPU_CORES} threads | ${SLABS} slabs | cache msg=${MSG_CACHE_MB}m rrset=${RRSET_CACHE_MB}m | IPv6=${DO_IP6}"

  # ── Build forward-addr block from DNS preset ──────────────────────
  case "$DNS_PRESET" in
    "quad9")
      _FWD_TLS="yes"
      _FWD_ADDRS="    forward-addr: 9.9.9.9@853#dns.quad9.net
    forward-addr: 149.112.112.112@853#dns.quad9.net
    forward-addr: 2620:fe::fe@853#dns.quad9.net
    forward-addr: 2620:fe::9@853#dns.quad9.net"
      ;;
    "cloudflare")
      _FWD_TLS="yes"
      _FWD_ADDRS="    forward-addr: 1.1.1.1@853#cloudflare-dns.com
    forward-addr: 1.0.0.1@853#cloudflare-dns.com
    forward-addr: 2606:4700:4700::1111@853#cloudflare-dns.com
    forward-addr: 2606:4700:4700::1001@853#cloudflare-dns.com"
      ;;
    "custom")
      _FWD_ADDRS=""
      # Clean input to remove any \r or \n that could break Unbound's lexer
      _clean_addrs=$(echo "$DNS_CUSTOM_ADDRS" | tr -d '\r\n' | xargs)
      [[ -n "$_clean_addrs" ]] || error "Custom DNS profile requires at least one resolver address"
      IFS=" " read -ra ADDR_ARRAY <<< "$_clean_addrs"
      _CUSTOM_TLS=false
      _CUSTOM_PLAIN=false
      for _addr in "${ADDR_ARRAY[@]}"; do
        if [ -n "$_addr" ]; then
          _hostport="${_addr%%#*}"
          _host="${_hostport%@*}"
          if ! python3 - "$_host" <<'PY' >/dev/null 2>&1
import ipaddress, sys
ipaddress.ip_address(sys.argv[1])
PY
          then
            error "Custom DNS forward address must use a literal IP: ${_addr}"
          fi
          if [[ "$_addr" == *"#"* ]]; then
            [[ "$_addr" == *"@853#"* ]] \
              || error "DNS-over-TLS address must use IP@853#hostname: ${_addr}"
            _CUSTOM_TLS=true
          else
            [[ "$_addr" != *"@853" ]] \
              || error "Port 853 requires a TLS authentication name: ${_addr}"
            _CUSTOM_PLAIN=true
          fi
          _FWD_ADDRS+=$'\n'"    forward-addr: ${_addr}"
        fi
      done
      if [[ "$_CUSTOM_TLS" == true && "$_CUSTOM_PLAIN" == true ]]; then
        error "Custom DNS profile cannot mix TLS and plain resolver addresses"
      fi
      if [[ "$_CUSTOM_TLS" == true ]]; then
        _FWD_TLS="yes"
      else
        _FWD_TLS="no"
      fi
      ;;

    *) # quad9-cf (default): Quad9 primary, Cloudflare fallback
      _FWD_TLS="yes"
      _FWD_ADDRS="    forward-addr: 9.9.9.9@853#dns.quad9.net
    forward-addr: 149.112.112.112@853#dns.quad9.net
    forward-addr: 2620:fe::fe@853#dns.quad9.net
    forward-addr: 2620:fe::9@853#dns.quad9.net
    forward-addr: 1.1.1.1@853#cloudflare-dns.com
    forward-addr: 1.0.0.1@853#cloudflare-dns.com
    forward-addr: 2606:4700:4700::1111@853#cloudflare-dns.com
    forward-addr: 2606:4700:4700::1001@853#cloudflare-dns.com"
      ;;
  esac

  DNSTAP_CONF_BLOCK=""
  if [[ "$DNSTAP_ENABLED" == true ]]; then
    DNSTAP_CONF_BLOCK=$(cat <<DNSTAPEOF
# ── Structured DNS telemetry for the Connections screen ─────
dnstap:
    dnstap-enable: yes
    dnstap-bidirectional: yes
    dnstap-socket-path: "${DNSTAP_SOCKET}"
    dnstap-send-identity: yes
    dnstap-send-version: yes
    dnstap-log-client-query-messages: no
    dnstap-log-client-response-messages: yes
DNSTAPEOF
)
  fi

  # ── Write the configuration file ────────────────────────────────
  cat > "$UNBOUND_CONF" << UBEOF
# SECENTRAL Unbound configuration
# Generated by installer on $(date -Iseconds)
# Hardware profile: ${CPU_CORES} CPU threads | ${TOTAL_RAM_MB}MB RAM
# DNS upstream preset: ${DNS_PRESET}
# Documentation: https://unbound.docs.nlnetlabs.nl/en/latest/

server:
    # ── Interfaces ───────────────────────────────────────
    # Bind only to loopback in host mode. In gateway mode the selected LAN
    # address is added below. Avoid 0.0.0.0 because it collides with the
    # systemd-resolved stub on 127.0.0.53 and unnecessarily exposes DNS on WAN.
    interface: 127.0.0.1
$([ -n "$_IPV6_IFACE_LINE" ] && echo "$_IPV6_IFACE_LINE")
$([ -n "$_LAN_IFACE_LINE" ] && echo "$_LAN_IFACE_LINE")
    port: 53

    # RPZ requires respip before the validator and iterator modules.
    module-config: "respip validator iterator"
    statistics-cumulative: yes
    extended-statistics: yes

    do-ip4: yes
    do-ip6: ${DO_IP6}
    do-udp: yes
    do-tcp: yes

    # ── Access Control ───────────────────────────────
    access-control: 0.0.0.0/0      refuse
$([ -n "$_IPV6_AC" ] && printf "%b\n" "$_IPV6_AC")
    access-control: 127.0.0.0/8    allow
    access-control: 10.0.0.0/8     allow
    access-control: 172.16.0.0/12  allow
    access-control: 192.168.0.0/16 allow
$([ -n "$_LAN_AC_LINE" ] && echo "$_LAN_AC_LINE")

    # ── Performance (auto-detected: ${CPU_CORES} cores, ${TOTAL_RAM_MB}MB RAM) ──────
    num-threads:         ${CPU_CORES}
    msg-cache-slabs:     ${SLABS}
    rrset-cache-slabs:   ${SLABS}
    key-cache-slabs:     ${SLABS}
    infra-cache-slabs:   ${SLABS}
    msg-cache-size:      ${MSG_CACHE_MB}m
    rrset-cache-size:    ${RRSET_CACHE_MB}m
    so-rcvbuf:           1m
    so-sndbuf:           1m
    outgoing-range:      4096
    num-queries-per-thread: 2048

    # ── Cache Tuning ──────────────────────────────────
    cache-min-ttl:       60
    cache-max-ttl:       86400
    neg-cache-size:      4m
    prefetch:            yes
    prefetch-key:        yes
    serve-expired:       yes
    serve-expired-ttl:   3600

    # ── Security & Privacy ───────────────────────────
    hide-identity:             yes
    hide-version:              yes
    harden-glue:               yes
    harden-dnssec-stripped:    yes
    harden-algo-downgrade:     yes
    harden-below-nxdomain:     yes
    harden-referral-path:      yes
    use-caps-for-id:           yes
    qname-minimisation:        yes
    aggressive-nsec:           yes
    deny-any:                  yes
    unwanted-reply-threshold:  10000
    private-address: 10.0.0.0/8
    private-address: 172.16.0.0/12
    private-address: 192.168.0.0/16
    private-address: 169.254.0.0/16
    private-address: fd00::/8
    private-address: fe80::/10

    # ── DNSSEC ──────────────────────────────────────────
    # The Debian/Ubuntu package-managed root anchor fragment is retained.

    # Disable DNSSEC for local/private domains (prevents SERVFAIL on internal zones)
    domain-insecure: "10.in-addr.arpa"
    domain-insecure: "16.172.in-addr.arpa"
    domain-insecure: "17.172.in-addr.arpa"
    domain-insecure: "18.172.in-addr.arpa"
    domain-insecure: "19.172.in-addr.arpa"
    domain-insecure: "20.172.in-addr.arpa"
    domain-insecure: "21.172.in-addr.arpa"
    domain-insecure: "22.172.in-addr.arpa"
    domain-insecure: "23.172.in-addr.arpa"
    domain-insecure: "24.172.in-addr.arpa"
    domain-insecure: "25.172.in-addr.arpa"
    domain-insecure: "26.172.in-addr.arpa"
    domain-insecure: "27.172.in-addr.arpa"
    domain-insecure: "28.172.in-addr.arpa"
    domain-insecure: "29.172.in-addr.arpa"
    domain-insecure: "30.172.in-addr.arpa"
    domain-insecure: "31.172.in-addr.arpa"
    domain-insecure: "168.192.in-addr.arpa"
    # Example: domain-insecure: "minha-empresa.local"

    # ── TLS for upstream DoT ────────────────────────────
    tls-cert-bundle: "/etc/ssl/certs/ca-certificates.crt"

    # ── Logging ────────────────────────────────────────
    verbosity:    1
    log-queries:  no
    log-replies:  no

    # ── Blocklist policy ───────────────────────────────
    # Loaded from ${UNBOUND_RPZ_CONF} as a standards-based RPZ zone.

${DNSTAP_CONF_BLOCK}

# ── Remote Control (required for unbound-control / SECENTRAL Dashboard) ──
# Run 'sudo unbound-control-setup' once to regenerate keys if needed.
remote-control:
    control-enable:    yes
    control-interface: 127.0.0.1
    control-port:      8953
    server-key-file:   /etc/unbound/unbound_server.key
    server-cert-file:  /etc/unbound/unbound_server.pem
    control-key-file:  /etc/unbound/unbound_control.key
    control-cert-file: /etc/unbound/unbound_control.pem

# Note: forward-zone is dynamically managed by SECENTRAL Net-Daemon in /etc/unbound/unbound.conf.d/secentral-forward.conf
UBEOF

  # Debian/Ubuntu load every *.conf fragment with include-toplevel. Keep the
  # selected upstream profile in its own complete top-level forward-zone.
  cat > /etc/unbound/unbound.conf.d/secentral-forward.conf << FWDEOF
# SECENTRAL upstream resolver profile: ${DNS_PRESET}
forward-zone:
    name: "."
    forward-tls-upstream: ${_FWD_TLS}
${_FWD_ADDRS}
FWDEOF
  chown root:unbound /etc/unbound/unbound.conf.d/secentral-forward.conf
  chmod 640 /etc/unbound/unbound.conf.d/secentral-forward.conf

  ensure_unbound_root_anchor
  # The RPZ zone and its static top-level fragment must exist before validation.
  ensure_unbound_rpz_zone

  # Generate TLS keys for remote-control. This is a required dashboard
  # dependency, not an optional warning: readiness, cache inspection and DNS
  # statistics all use unbound-control.
  command -v unbound-control-setup >/dev/null 2>&1 \
    || error "unbound-control-setup is missing from the installed Unbound package"
  if ! unbound-control-setup >/tmp/secentral-unbound-control-setup.log 2>&1; then
    cat /tmp/secentral-unbound-control-setup.log >&2 || true
    rm -f /tmp/secentral-unbound-control-setup.log
    error "Failed to generate Unbound remote-control certificates"
  fi
  rm -f /tmp/secentral-unbound-control-setup.log
  chown root:unbound /etc/unbound/unbound_*.key /etc/unbound/unbound_*.pem
  chmod 640 /etc/unbound/unbound_*.key /etc/unbound/unbound_*.pem
  for _control_file in \
    /etc/unbound/unbound_server.key \
    /etc/unbound/unbound_server.pem \
    /etc/unbound/unbound_control.key \
    /etc/unbound/unbound_control.pem; do
    [[ -s "$_control_file" ]] \
      || error "Unbound remote-control file was not created: $_control_file"
  done
  ok "unbound-control TLS keys generated"

  configure_unbound_apparmor

  chown root:unbound "$UNBOUND_CONF"
  chmod 640 "$UNBOUND_CONF"

  # Globally sanitize the generated configuration (strip \r and trailing spaces) to prevent lexer errors
  sed -i 's/\r//g' "$UNBOUND_CONF"
  sed -i 's/[[:space:]]*$//' "$UNBOUND_CONF"

  # Validate generated config
  if unbound-checkconf /etc/unbound/unbound.conf 2>&1; then
    ok "Unbound configuration valid"
  else
    error "Unbound configuration is invalid — check ${UNBOUND_CONF}"
  fi

  # Keep installation deterministic. When initial Gateway DHCP announces the
  # local resolver, Manager starts Unbound only after the managed LAN address
  # exists; other installs retain explicit dashboard activation.
  systemctl unmask  unbound 2>/dev/null || true
  systemctl stop    unbound 2>/dev/null || true
  systemctl disable unbound 2>/dev/null || true

  if [[ "$UNBOUND_AUTOSTART" == true ]]; then
    ok "Unbound configured — initial Gateway DHCP requires it; Manager will start it after LAN reconciliation."
  else
    ok "Unbound configured — STOPPED+DISABLED. Start via SECENTRAL dashboard."
  fi

  # Isolate dnscrypt-proxy strictly on loopback 127.0.0.1:5354
  mkdir -p /etc/systemd/system/dnscrypt-proxy.socket.d /etc/systemd/system/dnscrypt-proxy.service.d
  cat > /etc/systemd/system/dnscrypt-proxy.socket.d/secentral.conf <<'EOF'
[Socket]
ListenStream=
ListenDatagram=
ListenStream=127.0.0.1:5354
ListenDatagram=127.0.0.1:5354
EOF
  systemctl daemon-reload 2>/dev/null || true
  systemctl stop dnscrypt-proxy dnscrypt-proxy.socket 2>/dev/null || true
  systemctl disable dnscrypt-proxy dnscrypt-proxy.socket 2>/dev/null || true
  ok "dnscrypt-proxy isolated on 127.0.0.1:5354 (disabled by default; activated via dashboard upstream profile)"
else
  step "Skipping Unbound DNS (disabled by user)"
  ok "Unbound will not be installed/configured"
fi

# ── Step 8: Configure Suricata (if enabled) ───────────────────
if [[ "$INSTALL_SURICATA" == true ]] && command -v suricata &>/dev/null; then
  step "Configuring Suricata IDS/IPS (DISABLED by default)"

  # Determine which interface to monitor
  if [[ "$MODE" == "gateway" ]]; then
    MONITOR_IFACE="$LAN_IFACE"
  else
    MONITOR_IFACE="$IFACE"
  fi

  cat > "$SURICATA_CONF" << EOF
%YAML 1.1
---
# SECENTRAL Suricata config — managed by Net-Daemon
# Suricata is DISABLED+MASKED by default. Start via SECENTRAL dashboard.

vars:
  address-groups:
    HOME_NET: "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,fc00::/7]"
    EXTERNAL_NET: "!\$HOME_NET"
    HTTP_SERVERS: "\$HOME_NET"
    SMTP_SERVERS: "\$HOME_NET"
    SQL_SERVERS: "\$HOME_NET"
    DNS_SERVERS: "\$HOME_NET"
    TELNET_SERVERS: "\$HOME_NET"
    AIM_SERVERS: "\$EXTERNAL_NET"
    DC_SERVERS: "\$HOME_NET"
    DNP3_SERVER: "\$HOME_NET"
    DNP3_CLIENT: "\$HOME_NET"
    MODBUS_CLIENT: "\$HOME_NET"
    MODBUS_SERVER: "\$HOME_NET"
    ENIP_CLIENT: "\$HOME_NET"
    ENIP_SERVER: "\$HOME_NET"

  port-groups:
    HTTP_PORTS: "80"
    SHELLCODE_PORTS: "!80"
    ORACLE_PORTS: 1521
    SSH_PORTS: 22
    DNP3_PORTS: 20000
    MODBUS_PORTS: 502
    FILE_DATA_PORTS: "[\$HTTP_PORTS,110,143]"
    FTP_PORTS: 21
    GENEVE_PORTS: 6081
    TEREDO_PORTS: 3544
    VXLAN_PORTS: 4789

run-mode: workers
max-pending-packets: 1024
default-packet-size: 1514

detect-engine:
  - profile: medium
  - sgh-mpm-context: single

# Fail closed on engine exception/resource exhaustion when running inline IPS.
# In passive IDS mode Suricata treats auto as ignore.
exception-policy: auto

flow:
  memcap: 32mb
  hash-size: 65536
  prealloc: 10000
  emergency-recovery: 30

stream:
  memcap: 32mb
  checksum-validation: yes
  inline: auto
  bypass: no
  reassembly:
    memcap: 64mb
    depth: 1mb
    toserver-chunk-size: 2560
    toclient-chunk-size: 2560
    randomize-chunk-size: yes

defrag:
  memcap: 16mb
  hash-size: 32768
  trackers: 16384
  max-frags: 32768
  prealloc: yes
  timeout: 60

stats:
  enabled: yes
  interval: 10

# IDS mode (AF_PACKET) — switch to NFQUEUE for IPS via dashboard
af-packet:
  - interface: ${MONITOR_IFACE}
    cluster-id: 99
    cluster-type: cluster_flow
    defrag: yes
    use-mmap: yes
    mmap-locked: no
    tpacket-v3: yes
    ring-size: 1024
    block-size: 32768

outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: ${LOG_DIR}/suricata-eve.json
      types:
        - alert:
            tagged-packets: yes
            verdict: yes
        - drop:
            verdict: yes
        - flow
        - http
        - dns
        - tls
        - ssh
        - dhcp
        - stats:
            totals: yes
            threads: no
            deltas: yes

run-dir: /run/suricata/
unix-command:
  enabled: yes
  # Suricata resolves this relative to its build-time local-state directory.
  # Debian/Ubuntu use /var, so it becomes /var/run/suricata/... == /run/suricata/....
  filename: run/suricata/secentral-command.socket

logging:
  default-log-level: notice
  outputs:
    - console:
        enabled: no
    - file:
        enabled: yes
        level: info
        filename: ${LOG_DIR}/suricata.log

app-layer:
  protocols:
    http:
      enabled: yes
      libhtp:
        default-config:
          personality: IDS
          request-body-limit: 100kb
          response-body-limit: 100kb
    tls:
      enabled: yes
      detection-ports:
        dp: 443, 853
    dns:
      enabled: yes
    ssh:
      enabled: yes
    smtp:
      enabled: yes

classification-file: /var/lib/suricata/rules/classification.config
reference-config-file: /var/lib/suricata/rules/reference.config

rule-files:
  - suricata.rules
  - local.rules

default-rule-path: /var/lib/suricata/rules
EOF

  mkdir -p /var/lib/suricata/rules
  cat > /var/lib/suricata/rules/local.rules <<'EOF'
# SECENTRAL local Suricata rules
# BEGIN SECENTRAL MANAGED OBSERVABILITY RULES
# Informational canary: proves the IDS can observe the DNS-over-TLS path used by Unbound.
alert tcp $HOME_NET any -> $EXTERNAL_NET 853 (msg:"SECENTRAL INFO DNS over TLS observado"; flow:to_server; classtype:misc-activity; sid:9900001; rev:1; threshold: type limit, track by_dst, count 1, seconds 300;)
# END SECENTRAL MANAGED OBSERVABILITY RULES
EOF
  for _rule_support in classification.config reference.config; do
    if [[ -s "/etc/suricata/${_rule_support}" ]]; then
      install -m 640 "/etc/suricata/${_rule_support}" "/var/lib/suricata/rules/${_rule_support}"
    else
      printf '# SECENTRAL seed %s — refreshed by suricata-update\n' "${_rule_support}" \
        > "/var/lib/suricata/rules/${_rule_support}"
      chmod 640 "/var/lib/suricata/rules/${_rule_support}"
    fi
  done
  chown -R "${SECENTRAL_USER}:${SECENTRAL_GROUP}" /var/lib/suricata/ 2>/dev/null || true

  # Make the distro service consume the SECENTRAL-managed file even when an
  # administrator starts it manually. The dashboard rewrites these fixed-path
  # files after validating every IDS/IPS mode transition.
  cat > "${CONFIG_DIR}/suricata.env" << EOF
# SECENTRAL Suricata runtime capture parameters. IDS must explicitly select
# AF_PACKET; Manager switches this to -q 0 for IPS.
SURICATA_CAPTURE_ARGS="--af-packet"
EOF
  chmod 640 "${CONFIG_DIR}/suricata.env"
  chown "root:${SECENTRAL_GROUP}" "${CONFIG_DIR}/suricata.env"
  mkdir -p /etc/systemd/system/suricata.service.d
  cat > /etc/systemd/system/suricata.service.d/secentral.conf << EOF
[Unit]
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=
ExecReload=
ExecStop=
RuntimeDirectory=suricata
RuntimeDirectoryMode=0755
ExecStart=$(command -v suricata) --init-errors-fatal -c ${SURICATA_CONF} --pidfile /run/suricata.pid --set unix-command.enabled=yes --set unix-command.filename=run/suricata/secentral-command.socket --af-packet
# Capture mode is explicit in ExecStart. The dashboard rewrites this line to
# -q 0 for IPS, so a missing environment file can never erase the runmode.
# A failed managed start is returned to the web interface. The Manager owns
# explicit starts and optional boot activation, so do not hide failures in a
# systemd restart loop.
Restart=no
RestartSec=10s
KillSignal=SIGTERM
TimeoutStopSec=45s
EOF
  systemctl daemon-reload

  cat > /etc/logrotate.d/secentral-suricata << EOF
${LOG_DIR}/suricata-eve.json ${LOG_DIR}/suricata.log {
  daily
  rotate 7
  size 50M
  missingok
  notifempty
  compress
  delaycompress
  create 0640 root ${SECENTRAL_GROUP}
  sharedscripts
  postrotate
    if systemctl is-active --quiet suricata.service; then
      if command -v suricatasc >/dev/null 2>&1; then
        suricatasc /run/suricata/secentral-command.socket -c reopen-log-files >/dev/null 2>&1 || systemctl kill -s HUP suricata.service >/dev/null 2>&1 || true
      else
        systemctl kill -s HUP suricata.service >/dev/null 2>&1 || true
      fi
    fi
  endscript
}
EOF
  chmod 644 /etc/logrotate.d/secentral-suricata

  # Download initial ruleset (ET Open — free)
  if [[ "$SKIP_BLOCKLISTS" == false ]] && command -v suricata-update &>/dev/null; then
    info "Downloading Suricata ET Open rules (this may take a moment)..."
    if [[ "$VERBOSE" == true ]]; then
      suricata-update update-sources || true
      suricata-update enable-source et/open || true
    else
      suricata-update update-sources 2>/dev/null || true
      suricata-update enable-source et/open 2>/dev/null || true
    fi
    printf '%s\n' '# IDS install: keep upstream rule actions unchanged' > "${CONFIG_DIR}/suricata-drop.conf"
    {
      printf '%s\n' '# SECENTRAL: industrial parsers are opt-in; keep their distro decoder events out of the shared ruleset.'
      printf '%s\n' 'group:dnp3-events.rules' 'group:modbus-events.rules'
      printf '%s\n' 2270000 2270001 2270002 2270003 2270004
      printf '%s\n' 2250001 2250002 2250003 2250004 2250005 2250006 2250007 2250008 2250009
    } > "$SURICATA_DISABLE_CONF"
    chmod 640 "$SURICATA_DISABLE_CONF"
    _suricata_update_log="$(mktemp /tmp/secentral-suricata-update.XXXXXX)"
    _suricata_update_ok=true
    if [[ "$VERBOSE" == true ]]; then
      if ! suricata-update --no-reload --no-test \
        --suricata-conf "$SURICATA_CONF" \
        --disable-conf "$SURICATA_DISABLE_CONF" \
        --drop-conf "${CONFIG_DIR}/suricata-drop.conf" \
        --output /var/lib/suricata/rules/ 2>&1 | tee "$_suricata_update_log"; then
        _suricata_update_ok=false
      fi
    else
      if ! suricata-update --no-reload --no-test \
        --suricata-conf "$SURICATA_CONF" \
        --disable-conf "$SURICATA_DISABLE_CONF" \
        --drop-conf "${CONFIG_DIR}/suricata-drop.conf" \
        --output /var/lib/suricata/rules/ >"$_suricata_update_log" 2>&1; then
        _suricata_update_ok=false
      fi
      tail -3 "$_suricata_update_log" || true
    fi
    if [[ "$_suricata_update_ok" != true ]]; then
      warn "Suricata rule update failed — the validated local/distribution fallback will be retained when possible"
    fi
    _suricata_feed_degraded=false
    if grep -Eqi 'failed to (fetch|download)|no index exists|will use bundled|using bundled' "$_suricata_update_log"; then
      _suricata_feed_degraded=true
    fi
    _suricata_rule_count="$(grep -hEc '^(alert|pass|drop|reject|rejectsrc|rejectdst|rejectboth)[[:space:]]' /var/lib/suricata/rules/*.rules 2>/dev/null | awk '{s+=$1} END {print s+0}')"
    if suricata -T --init-errors-fatal -c "$SURICATA_CONF" >/tmp/secentral-suricata-test.log 2>&1; then
      if [[ "$_suricata_feed_degraded" == true || "$_suricata_update_ok" != true ]]; then
        warn "Suricata validado com ${_suricata_rule_count} regras, mas a fonte externa está degradada; mantendo fallback local/distribuição sem desativar a validação TLS"
      else
        ok "Suricata ET Open atualizado e configuração validada (${_suricata_rule_count} regras): $SURICATA_CONF"
      fi
    else
      tail -20 /tmp/secentral-suricata-test.log >&2 || true
      warn "Initial Suricata rules or managed configuration ($SURICATA_CONF) did not pass strict validation; the service remains disabled"
    fi
    rm -f /tmp/secentral-suricata-test.log "$_suricata_update_log"
  fi

  # Triple-ensure suricata is STOPPED and MASKED
  systemctl stop suricata 2>/dev/null || true
  systemctl disable suricata 2>/dev/null || true
  systemctl mask suricata 2>/dev/null || true
  systemctl reset-failed suricata 2>/dev/null || true

  ok "Suricata configured — DISABLED+MASKED. Enable via SECENTRAL dashboard."
fi

# ── Step 9: Prepare DNS Response Policy Zone ─────────────────
DOMAIN_COUNT=0
if [[ "$INSTALL_UNBOUND" == true ]]; then
  step "Preparing DNS Response Policy Zone (Lazy Loading)"
  ensure_unbound_rpz_zone
  ok "Managed RPZ zone ready (activate lists via dashboard)"
fi

# ── Step 10: Initialize database ──────────────────────────────
step "Initializing database"

touch "$DB_PATH"
chown "${SECENTRAL_USER}:${SECENTRAL_GROUP}" "$DB_PATH"
chmod 640 "$DB_PATH"
ok "Database path prepared: ${DB_PATH}"

# ── Step 11: Systemd services ─────────────────────────────────
step "Installing and enabling systemd services"

# SCRIPT_DIR already set at top of script

# systemd fails the entire service namespace with status 226/NAMESPACE when a
# path listed in ReadWritePaths does not exist. Linux Mint and some Ubuntu
# installations ship systemd-resolved without creating its drop-in directory
# until the first local override is written. Create it before loading the
# Net-Daemon unit; systems without systemd-resolved keep using the resolv.conf
# fallback and the unit also marks this path as optional.
if systemctl cat systemd-resolved.service >/dev/null 2>&1; then
  install -d -o root -g root -m 0755 /etc/systemd/resolved.conf.d
fi
if [[ "$INSTALL_WIREGUARD" == true ]]; then
  install -d -o root -g root -m 0700 /etc/wireguard
  [[ -x /usr/bin/wg && -x /usr/bin/wg-quick ]] \
    || error "WireGuard tools were requested but wg/wg-quick are unavailable"
  ok "WireGuard backend installed; no tunnel was activated before validated configuration"
fi

install -m 644 "${SCRIPT_DIR}/../configs/systemd/secentral-netdaemon.service" /etc/systemd/system/
install -m 644 "${SCRIPT_DIR}/../configs/systemd/secentral-manager.service"   /etc/systemd/system/
install -m 644 "${SCRIPT_DIR}/../configs/systemd/secentral-dhcp.service"      /etc/systemd/system/

# Validate the exact units that will be loaded. At this point their binaries,
# EnvironmentFiles and TLS credential sources already exist, so verification
# can fail closed instead of accepting a unit that systemd would reject later.
if command -v systemd-analyze >/dev/null 2>&1; then
  if ! SYSTEMD_PAGER=cat TERM=dumb systemd-analyze verify \
      /etc/systemd/system/secentral-netdaemon.service \
      /etc/systemd/system/secentral-manager.service \
      /etc/systemd/system/secentral-dhcp.service >/tmp/secentral-systemd-verify.log 2>&1; then
    cat /tmp/secentral-systemd-verify.log >&2 || true
    error "systemd unit verification failed"
  fi
  rm -f /tmp/secentral-systemd-verify.log
  ok "systemd unit files verified"
else
  warn "systemd-analyze not available; unit syntax verification skipped"
fi

# Start from a known state; Manager enables DHCP only after the persisted scope and its dependencies are ready.
systemctl disable --now secentral-dhcp 2>/dev/null || true


systemctl daemon-reload
systemctl enable secentral-netdaemon secentral-manager
systemctl restart secentral-netdaemon

sleep 2

systemctl restart secentral-manager

ok "Services enabled and started"

# ── Step 12: operating-mode confirmation ─────────────────────
if [[ "$MODE" == "gateway" ]]; then
  ok "Gateway forwarding and kernel hardening applied"
else
  ok "Host forwarding disabled and kernel hardening applied"
fi

# ── Step 13: Health check ─────────────────────────────────────
step "Verifying installation"

ERRORS=0

# Check daemon socket (wait up to 8s for daemon to fully start)
for i in 1 2 3 4; do
  [[ -S "/run/secentral/fw-daemon.sock" ]] && break
  sleep 2
done
if [[ -S "/run/secentral/fw-daemon.sock" ]]; then
  ok "Net-Daemon socket: /run/secentral/fw-daemon.sock"
else
  warn "Net-Daemon socket not found — check: journalctl -u secentral-netdaemon"
  ((ERRORS++)) || true
fi

# Check Manager API with startup grace period.
_http_code=""
for _attempt in $(seq 1 10); do
  _http_code=$(curl -s -o /dev/null -w "%{http_code}" \
      --connect-timeout 2 --max-time 3 \
      --insecure https://127.0.0.1:${MANAGER_PORT}/api/auth/login \
      -H "Content-Type: application/json" \
      -d '{"username":"x","password":"x"}' 2>/dev/null || true)
  [[ "$_http_code" =~ ^[234] ]] && break
  sleep 2
done
if [[ "$_http_code" =~ ^[234] ]]; then
  ok "Manager API responding securely on :${MANAGER_PORT} (HTTPS $_http_code)"

  # The bootstrap password is needed only for the first successful Manager
  # start. Do not leave a reusable administrator credential in a persistent
  # EnvironmentFile after the account has been seeded. The shell variable is
  # kept only long enough to print the one-time value at the end of this run.
  _manager_env_tmp=$(mktemp "${CONFIG_DIR}/.manager.env.XXXXXX")
  awk '
    /^SECENTRAL_INITIAL_ADMIN_PASSWORD=/ {
      print "SECENTRAL_INITIAL_ADMIN_PASSWORD="
      next
    }
    { print }
  ' "${CONFIG_DIR}/manager.env" > "$_manager_env_tmp"
  install -o root -g "$SECENTRAL_GROUP" -m 640 "$_manager_env_tmp" "${CONFIG_DIR}/manager.env"
  rm -f "$_manager_env_tmp"
  ok "One-time administrator bootstrap secret removed from manager.env"
else
  warn "Manager API not responding (HTTP ${_http_code:-timeout}) — check: journalctl -u secentral-manager"
  ((ERRORS++)) || true
fi

# TLS material remains root-only at rest. The running unprivileged Manager gets
# a private runtime copy through systemd credentials, which is proven indirectly
# by the successful HTTPS health check above.
_tls_dir_state="$(stat -c '%U:%G %a' "$TLS_DIR" 2>/dev/null || true)"
_tls_key_state="$(stat -c '%U:%G %a' "$TLS_KEY" 2>/dev/null || true)"
if [[ "$_tls_dir_state" == "root:root 700" && "$_tls_key_state" == "root:root 600" ]]; then
  ok "TLS private key source is root-only (${TLS_KEY})"
else
  warn "Unexpected TLS source permissions: dir=${_tls_dir_state:-missing} key=${_tls_key_state:-missing}"
  ((ERRORS++)) || true
fi
if runuser -u "$SECENTRAL_USER" -- test -r "$TLS_KEY" 2>/dev/null; then
  warn "Unprivileged Manager account can read the source TLS private key directly"
  ((ERRORS++)) || true
else
  ok "Manager cannot read the source TLS key directly; systemd credential isolation is active"
fi
if secentral_tls_pair_valid "$TLS_CERT" "$TLS_KEY"; then
  ok "Management TLS certificate/key pair validates and matches"
else
  warn "Management TLS certificate/key validation failed after service start"
  ((ERRORS++)) || true
fi

# Check Unbound end-to-end. If initial Gateway DHCP advertises the local
# resolver, Manager must have started/enabled Unbound before DHCP. Other
# installs retain explicit opt-in service activation.
if [[ "$INSTALL_UNBOUND" == true ]]; then
  _unbound_since=$(date '+%Y-%m-%d %H:%M:%S')
  # Do not stop an initial Gateway resolver that DHCP already depends on.
  if [[ "$UNBOUND_AUTOSTART" != true ]]; then
    systemctl stop unbound 2>/dev/null || true
  fi
  _unbound_bind_conflict="$(ss -H -lntup 2>/dev/null \
    | grep -E '(^|[[:space:]])[^[:space:]]*:53[[:space:]]' \
    | grep -Ev '127\.0\.0\.(53|54)(%lo)?:53' \
    | grep -Fv 'users:(("unbound"' || true)"
  if [[ -n "$_unbound_bind_conflict" ]]; then
    if [[ "$UNBOUND_AUTOSTART" == true ]]; then
      warn "Another local service owns DNS port 53 while initial Gateway DHCP requires Unbound; the resolver dependency is not satisfied."
      ((ERRORS++)) || true
    else
      warn "Another local service already owns DNS port 53; preserving it and skipping the temporary Unbound listener smoke test because Unbound is opt-in for this install."
    fi
    [[ "$VERBOSE" == true ]] && printf '%s\n' "$_unbound_bind_conflict" >&2
  else
    systemctl reset-failed unbound 2>/dev/null || true
    if systemctl start unbound; then
    _unbound_ready=false
    if retry_with_progress \
        "Waiting for Unbound control channel" 10 1 \
        unbound_control_ready; then
      _unbound_ready=true
    fi
    if [[ "$_unbound_ready" == true ]]; then
      ok "Unbound service starts with the generated configuration"
    else
      warn "Unbound started but remote-control did not become ready"
      ((ERRORS++)) || true
    fi

    if retry_with_progress \
        "Testing the local DNS listener" 3 1 \
        dns_answer_available 127.0.0.1 localhost A 2; then
      ok "Unbound answers DNS on 127.0.0.1:53"
    else
      warn "Unbound did not answer the local DNS smoke test after 3 attempts"
      ((ERRORS++)) || true
    fi

    if retry_with_progress \
        "Testing the selected upstream DNS profile" 4 2 \
        dns_answer_available 127.0.0.1 example.com A 5; then
      ok "Unbound resolves upstream queries through the selected profile"
    else
      warn "Unbound started, but the selected external upstream resolver did not answer after 4 attempts; local configuration remains valid"
    fi

    if ss -lntup 2>/dev/null | grep -Eq '127\.0\.0\.1:53[[:space:]]'; then
      ok "Unbound listener found on 127.0.0.1:53"
    else
      warn "Expected Unbound listener 127.0.0.1:53 was not found"
      ((ERRORS++)) || true
    fi
    if [[ "$MODE" == "gateway" && -n "$LAN_IPV4_CIDR" ]]; then
      _lan_dns_ip="${LAN_IPV4_CIDR%/*}"
      if retry_with_progress "Testing the Gateway LAN DNS listener" 3 1 dns_answer_available "$_lan_dns_ip" localhost A 2; then
        ok "Unbound answers DNS on Gateway LAN ${_lan_dns_ip}:53"
      else
        warn "Unbound did not answer on Gateway LAN ${_lan_dns_ip}:53"
        ((ERRORS++)) || true
      fi
    fi
    if [[ "$MODE" == "host" ]] && ss -lntup 2>/dev/null | grep -Eq '(^|[[:space:]])0\.0\.0\.0:53[[:space:]]'; then
      warn "Unbound is unexpectedly listening on all IPv4 interfaces"
      ((ERRORS++)) || true
    fi

    if [[ "$DNSTAP_ENABLED" == true ]]; then
      if [[ ! -S "$DNSTAP_SOCKET" ]]; then
        warn "dnstap socket not found: ${DNSTAP_SOCKET}"
        ((ERRORS++)) || true
      elif ! id -nG unbound 2>/dev/null | tr ' ' '\n' | grep -Fxq "$DNSTAP_GROUP"; then
        warn "Unbound is not a member of ${DNSTAP_GROUP}"
        ((ERRORS++)) || true
      elif [[ "$(stat -c '%G' "$(dirname "$DNSTAP_SOCKET")" 2>/dev/null || true)" != "$DNSTAP_GROUP" ]]; then
        warn "dnstap runtime directory does not belong to ${DNSTAP_GROUP}"
        ((ERRORS++)) || true
      elif ! runuser -u unbound -- test -w "$DNSTAP_SOCKET"; then
        warn "Unbound user cannot access the dnstap socket"
        ((ERRORS++)) || true
      elif journalctl -u unbound --since "$_unbound_since" --no-pager 2>/dev/null | grep -Eqi 'dnstap.*permission denied'; then
        warn "AppArmor or Unix permissions denied the dnstap connection"
        ((ERRORS++)) || true
      else
        ok "Unbound can access the SECENTRAL dnstap socket"
      fi
    fi
    else
      warn "Unbound failed its startup smoke test — check: journalctl -u unbound"
      ((ERRORS++)) || true
    fi
  fi
  if [[ "$UNBOUND_AUTOSTART" == true ]]; then
    if systemctl is-active --quiet unbound && systemctl is-enabled --quiet unbound; then
      ok "Unbound remains enabled+active for the initial Gateway DHCP resolver"
    else
      warn "Initial Gateway DHCP expects Unbound, but the service is not enabled+active"
      ((ERRORS++)) || true
    fi
  else
    systemctl stop unbound 2>/dev/null || true
    systemctl disable unbound 2>/dev/null || true
    ok "Unbound left disabled+stopped; enable it from the dashboard"
  fi
else
  info "Unbound skipped (disabled by user)"
fi

# Preserve a working host resolver. Initial Gateway+DHCP may intentionally use
# Unbound locally; other modes keep the OS resolver untouched.
RESOLV_NS=$(awk '$1=="nameserver" {print $2; exit}' /etc/resolv.conf 2>/dev/null || true)
if [[ -z "$RESOLV_NS" ]]; then
  # Absence of a resolver can be a pre-existing/external network condition.
  warn "System resolver currently has no nameserver entry"
elif [[ "$RESOLV_NS" == "127.0.0.1" ]] && ! ss -lntup 2>/dev/null | grep -Eq '127\.0\.0\.1:53[[:space:]]'; then
  warn "System DNS points to 127.0.0.1 but no local resolver is listening"
  ((ERRORS++)) || true
else
  ok "System DNS remains assigned to the active OS resolver (${RESOLV_NS})"
fi

# Check persisted firewall state and the runtime policy applied from SQLite.
# Manager may still be completing boot reconciliation when verification starts;
# sqlite3 without a busy timeout can turn a short-lived lock into a false
# "no rules" result even though the API is already healthy.
RULE_COUNT=""
for _attempt in $(seq 1 10); do
  RULE_COUNT=$(sqlite3 -cmd '.timeout 2000' "$DB_PATH" 'SELECT COUNT(*) FROM firewall_rules;' 2>/dev/null || true)
  if [[ "$RULE_COUNT" =~ ^[0-9]+$ ]] && (( RULE_COUNT > 0 )); then
    break
  fi
  [[ "$_attempt" -lt 10 ]] && sleep 1
done
if [[ "$RULE_COUNT" =~ ^[0-9]+$ ]] && (( RULE_COUNT > 0 )); then
  ok "Firewall desired state persisted in SQLite (${RULE_COUNT} rules)"
else
  warn "No firewall rules found in SQLite after waiting for Manager bootstrap"
  ((ERRORS++)) || true
fi

POLICY=""
for _attempt in $(seq 1 10); do
  POLICY=$(nft list chain inet secentral input 2>/dev/null | grep -oE 'policy (accept|drop)' | awk '{print $2}' | head -1 || true)
  [[ "$POLICY" == "drop" ]] && break
  sleep 1
done
if [[ "$POLICY" == "drop" ]]; then
  ok "Firewall rules from SQLite applied to nftables (input policy: drop)"
else
  warn "Runtime firewall policy is '${POLICY:-unknown}', expected 'drop'; boot safety rules may still be active"
  journalctl -u secentral-manager -n 20 --no-pager 2>/dev/null | grep 'boot sync' || true
  ((ERRORS++)) || true
fi

if [[ "$MODE" == "gateway" ]]; then
  _forward_policy=$(nft list chain inet secentral forward 2>/dev/null | grep -oE 'policy (accept|drop)' | awk '{print $2}' | head -1 || true)
  if [[ "$_forward_policy" == "drop" ]]; then
    ok "Gateway forward policy is fail-closed (drop)"
  else
    warn "Gateway forward policy is '${_forward_policy:-unknown}', expected drop"
    ((ERRORS++)) || true
  fi
  if [[ "$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo 0)" == "1" ]]; then
    ok "IPv4 forwarding is enabled for Gateway mode"
  else
    warn "net.ipv4.ip_forward is not enabled in Gateway mode"
    ((ERRORS++)) || true
  fi
  if [[ "$(sysctl -n net.ipv6.conf.all.forwarding 2>/dev/null || echo 0)" == "0" ]]; then
    ok "IPv6 forwarding remains disabled until Gateway IPv6 provisioning is implemented"
  else
    warn "IPv6 forwarding is unexpectedly enabled during the IPv4-only Gateway stabilization phase"
    ((ERRORS++)) || true
  fi
  if [[ -n "$LAN_IPV4_CIDR" ]]; then
    if ip -4 addr show dev "$LAN_IFACE" 2>/dev/null | grep -Fq "inet ${LAN_IPV4_CIDR}"; then
      ok "Managed LAN address is present on ${LAN_IFACE}: ${LAN_IPV4_CIDR}"
    else
      warn "Managed LAN address ${LAN_IPV4_CIDR} is not present on ${LAN_IFACE} (LAN divergent)"
      ((ERRORS++)) || true
    fi
  fi

  # Install systemd sleep hook for suspend/hibernate resilience
  mkdir -p /lib/systemd/system-sleep /etc/systemd/system-sleep
  cat > /lib/systemd/system-sleep/secentral-sleep.sh <<'EOF'
#!/bin/sh
case "$1/$2" in
  post/*)
    # Reconcile lost LAN IPs and restart services on resume from sleep/hibernation
    systemctl restart secentral-netdaemon 2>/dev/null || true
    ;;
esac
EOF
  chmod +x /lib/systemd/system-sleep/secentral-sleep.sh
  cp -f /lib/systemd/system-sleep/secentral-sleep.sh /etc/systemd/system-sleep/secentral-sleep.sh 2>/dev/null || true
  ok "Systemd sleep/hibernate resilience hook installed"
  if retry_with_progress "Waiting for Gateway outbound masquerade" 20 1 gateway_masquerade_ready; then
    ok "Gateway outbound masquerade is loaded for ${WAN_IFACE}"
  else
    warn "Expected outbound masquerade for Gateway WAN ${WAN_IFACE} was not found after Manager reconciliation"
    ((ERRORS++)) || true
  fi
  if [[ "$LAN_DHCP_ENABLED" == true ]]; then
    if retry_with_progress "Waiting for initial LAN DHCP reconciliation" 20 1 initial_dhcp_runtime_ready; then
      ok "Initial LAN DHCP configuration validates and service is stably active"
    else
      if [[ -s "${CONFIG_DIR}/dnsmasq-dhcp.conf" ]] && dnsmasq --test --conf-file="${CONFIG_DIR}/dnsmasq-dhcp.conf" >/dev/null 2>&1; then
        warn "Initial LAN DHCP configuration validates, but secentral-dhcp did not become stably active"
      else
        warn "Initial LAN DHCP configuration was not reconciled or is invalid"
      fi
      _dhcp_runtime_journal="$(journalctl -u secentral-dhcp.service -n 30 -o cat --no-pager 2>/dev/null || true)"
      _dhcp_runtime_error="$(printf '%s\n' "$_dhcp_runtime_journal" \
        | grep -Ei 'cannot|permission|permissão|denied' | tail -1 || true)"
      if [[ -z "$_dhcp_runtime_error" ]]; then
        _dhcp_runtime_error="$(printf '%s\n' "$_dhcp_runtime_journal" \
          | grep -Ei 'failed|error' | tail -1 || true)"
      fi
      if [[ -n "$_dhcp_runtime_error" ]]; then
        warn "Last secentral-dhcp runtime error: ${_dhcp_runtime_error}"
      fi
      unset _dhcp_runtime_error _dhcp_runtime_journal
      ((ERRORS++)) || true
    fi
  fi
fi

if [[ "$(sysctl -n net.netfilter.nf_conntrack_acct 2>/dev/null || echo 0)" == "1" ]]; then
  ok "Conntrack accounting enabled (bytes and packets available for new flows)"
else
  warn "Conntrack accounting is disabled; Connections traffic counters will remain zero"
  ((ERRORS++)) || true
fi

# Check Suricata is properly masked
if [[ "$INSTALL_SURICATA" == true ]]; then
  SURI_STATUS=$(systemctl is-enabled suricata 2>/dev/null || true)
  SURI_RUNTIME=$(systemctl is-active suricata 2>/dev/null || true)
  [[ -z "$SURI_STATUS" ]] && SURI_STATUS="unknown"
  [[ -z "$SURI_RUNTIME" ]] && SURI_RUNTIME="unknown"
  if [[ "$SURI_STATUS" == "masked" ]]; then
    if [[ "$SURI_RUNTIME" == "inactive" ]]; then
      ok "Suricata is masked and inactive (won't auto-start)"
    else
      warn "Suricata is masked but runtime state is ${SURI_RUNTIME}; expected inactive"
      ((ERRORS++)) || true
    fi
  else
    warn "Suricata status: ${SURI_STATUS} — expected 'masked'"
    ((ERRORS++)) || true
  fi
fi

# ── Summary ───────────────────────────────────────────────────
echo ""
echo -e "${BOLD}${GREEN}════════════════════════════════════════${RESET}"
echo -e "${BOLD}  SECENTRAL Installation Complete${RESET}"
echo -e "${BOLD}${GREEN}════════════════════════════════════════${RESET}"
echo ""
echo -e "  Mode:          ${BOLD}${MODE}${RESET}"
if [[ "$MODE" == "host" ]]; then
echo -e "  Interface:     ${BOLD}${IFACE}${RESET}"
else
echo -e "  WAN interface: ${BOLD}${WAN_IFACE}${RESET}"
echo -e "  LAN interface: ${BOLD}${LAN_IFACE}${RESET}"
fi
echo ""
echo -e "  ${BOLD}Web UI:${RESET}        https://<IP>:${MANAGER_PORT}/app/
  ${BOLD}Admin user:${RESET}    admin
  ${BOLD}Admin password:${RESET} ${YELLOW}${ADMIN_PASS}${RESET} (change after first login!)
"
echo ""
echo -e "  ${BOLD}Services:${RESET}"
echo -e "    systemctl status secentral-netdaemon"
echo -e "    systemctl status secentral-manager"
echo -e "    systemctl status unbound"
if [[ "$MODE" == "gateway" && "$LAN_DHCP_ENABLED" == true ]]; then
echo -e "    systemctl status secentral-dhcp"
fi
echo ""
if [[ "$INSTALL_SURICATA" == true ]]; then
echo -e "  ${YELLOW}Suricata is MASKED by default.${RESET}"
echo -e "  Start via: ${BOLD}SECENTRAL dashboard → IDS/IPS → Iniciar proteção${RESET}"
echo -e "  The Net-Daemon validates the YAML/rules and unmasks the service safely."
echo ""
fi
if [[ "$INSTALL_UNBOUND" == true ]]; then
if [[ "$UNBOUND_AUTOSTART" == true ]]; then
  echo -e "  ${BOLD}DNS:${RESET}       Unbound (${DNS_PRESET}) — ativo para DHCP da LAN"
else
  echo -e "  ${BOLD}DNS:${RESET}       Unbound (${DNS_PRESET}) — desativado, ative via dashboard"
fi
echo -e "  ${BOLD}Blocklist:${RESET} ${DOMAIN_COUNT:-0} domínios bloqueados"
else
echo -e "  ${BOLD}DNS:${RESET}       Unbound não instalado"
fi
echo ""
echo -e "  ${BOLD}Tetragon eBPF (opcional):${RESET}"
echo -e "    Módulo de segurança de runtime ${YELLOW}não instalado automaticamente${RESET}."
echo -e "    Modo configurado: ${BOLD}${MODE}${RESET} (reportado ao Net-Daemon via SECENTRAL_INITIAL_MODE)"
echo -e "    O instalador do SECENTRAL não executa scripts remotos nem habilita este serviço por conta própria."
echo -e "    Instale somente uma release/pacote oficial verificado conforme a documentação do Tetragon:"
echo -e "      https://tetragon.io/docs/installation/package/"
echo -e "    Após instalar, ative via: ${BOLD}SECENTRAL dashboard → Segurança → Iniciar observação${RESET}"
echo -e "    O Net-Daemon verifica pré-requisitos do kernel (BTF, bpffs, lockdown) automaticamente."
echo ""
if [[ $ERRORS -gt 0 ]]; then
  echo -e "  ${RED}✗  $ERRORS validation error(s) — installation requires attention${RESET}"
else
  echo -e "  ${GREEN}✓  All checks passed${RESET}"
fi
echo ""
echo -e "  ${BOLD}Change the admin password after first login!${RESET}"
echo -e "  To remove SECENTRAL and restore the previous state: ${BOLD}sudo secentral-uninstall${RESET}"
echo ""

if [[ $ERRORS -gt 0 ]]; then
  exit 1
fi

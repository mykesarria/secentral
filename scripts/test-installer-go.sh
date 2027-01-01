#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

make_fake_go() {
  local path="$1" version="$2"
  cat > "$path" <<SCRIPT
#!/usr/bin/env bash
if [[ "\${1:-}" == "version" ]]; then
  printf 'go version go%s linux/amd64\\n' '$version'
  exit 0
fi
if [[ "\${1:-}" == "env" && "\${2:-}" == "GOVERSION" ]]; then
  printf 'go%s\\n' '$version'
  exit 0
fi
exit 0
SCRIPT
  chmod 755 "$path"
}

make_fake_go "$TMP/go-old" 1.26.5
make_fake_go "$TMP/go-supported" 1.26.12
make_fake_go "$TMP/go-newest" 1.99.5

cat > "$TMP/go-auto-wrapper" <<'SCRIPT'
#!/usr/bin/env bash
if [[ "${1:-}" == "version" ]]; then
  if [[ "${GOTOOLCHAIN:-auto}" == "local" ]]; then
    printf 'go version go1.24.4 linux/amd64\n'
  else
    printf 'go version go1.26.12 linux/amd64\n'
  fi
  exit 0
fi
exit 0
SCRIPT
chmod 755 "$TMP/go-auto-wrapper"

# curl must never be reached when a compatible compiler exists.
mkdir -p "$TMP/bin"
cat > "$TMP/bin/curl" <<'SCRIPT'
#!/usr/bin/env bash
printf 'curl must not be called when Go 1.26.12+ exists\n' >&2
exit 97
SCRIPT
chmod 755 "$TMP/bin/curl"

export SECENTRAL_INSTALLER_LIBRARY_ONLY=1
export SECENTRAL_GO_CANDIDATES="$TMP/go-old:$TMP/go-supported:$TMP/go-newest"
export SECENTRAL_GO_TOOLCHAIN_BASE="$TMP/toolchains"
export SECENTRAL_GO_DOWNLOAD_CACHE="$TMP/downloads"
export SECENTRAL_GO_BUILD_CACHE="$TMP/go-build"
export SECENTRAL_GO_MOD_CACHE="$TMP/go-mod"
export PATH="$TMP/bin:/usr/bin:/bin"

# shellcheck source=../installer/install.sh
source "$ROOT/installer/install.sh"

version_ge 1.25.0 1.25.0
version_ge 1.26.5 1.25.0
if version_ge 1.24.9 1.25.0; then
  printf 'version_ge accepted an unsupported Go release\n' >&2
  exit 1
fi
version_ge "$(go_version_of "$TMP/go-supported")" "$GO_MIN_VERSION"
if version_ge "$(go_version_of "$TMP/go-old")" "$GO_MIN_VERSION"; then
  printf 'installer accepted a Go release with known net/http vulnerabilities\n' >&2
  exit 1
fi

[[ "$(go_version_of "$TMP/go-auto-wrapper")" == "1.24.4" ]]
printf 'PASS: installer detects the local compiler version without auto-toolchain false positives\n'

resolve_go_toolchain
[[ "$GO_BIN" == "$TMP/go-newest" ]]
[[ "$GO_VERSION_SELECTED" == "1.99.5" ]]

printf 'PASS: installer reuses the newest existing Go 1.26.12+ compiler\n'

retry_count=0
succeed_on_third_attempt() {
  retry_count=$((retry_count + 1))
  (( retry_count >= 3 ))
}
retry_with_progress "Testing retry helper" 4 0 succeed_on_third_attempt
[[ "$retry_count" == "3" ]]

retry_count=0
always_fail_attempt() {
  retry_count=$((retry_count + 1))
  return 1
}
if retry_with_progress "Testing exhausted retries" 2 0 always_fail_attempt; then
  printf 'retry helper unexpectedly accepted an exhausted command\n' >&2
  exit 1
fi
[[ "$retry_count" == "2" ]]

printf 'PASS: installer validation retries stop on success and report exhaustion\n'

cat > "$TMP/go-fail-test" <<'SCRIPT'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$FAKE_GO_LOG"
if [[ "${1:-}" == "test" ]]; then
  exit 42
fi
exit 0
SCRIPT
chmod 755 "$TMP/go-fail-test"

export FAKE_GO_LOG="$TMP/go-invocations.log"
GO_BIN="$TMP/go-fail-test"
cat > "$TMP/npm-pass" <<'SCRIPT'
#!/usr/bin/env bash
exit 0
SCRIPT
chmod 755 "$TMP/npm-pass"
NPM_BIN="$TMP/npm-pass"
mkdir -p "$TMP/build-output" "$GO_BUILD_CACHE" "$GO_MOD_CACHE"
if run_source_build_pipeline "$ROOT" "$TMP/build-output"; then
  printf 'source build pipeline ignored a failed go test\n' >&2
  exit 1
fi
grep -Fxq 'test ./...' "$FAKE_GO_LOG"
if grep -q '^build ' "$FAKE_GO_LOG"; then
  printf 'source build pipeline continued building after failed tests\n' >&2
  exit 1
fi

printf 'PASS: installer source build stops immediately after a failed test\n'

cat > "$TMP/npm-fail-build" <<'SCRIPT'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$FAKE_NPM_LOG"
if [[ " $* " == *" run build "* ]]; then
  exit 43
fi
exit 0
SCRIPT
chmod 755 "$TMP/npm-fail-build"

cat > "$TMP/go-must-not-run" <<'SCRIPT'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$FAKE_GO_EARLY_LOG"
exit 0
SCRIPT
chmod 755 "$TMP/go-must-not-run"

export FAKE_NPM_LOG="$TMP/npm-invocations.log"
export FAKE_GO_EARLY_LOG="$TMP/go-early-invocations.log"
NPM_BIN="$TMP/npm-fail-build"
GO_BIN="$TMP/go-must-not-run"
if run_source_build_pipeline "$ROOT" "$TMP/build-output"; then
  printf 'source build pipeline ignored a failed frontend build\n' >&2
  exit 1
fi
grep -q 'run build' "$FAKE_NPM_LOG"
if [[ -s "$FAKE_GO_EARLY_LOG" ]]; then
  printf 'source build pipeline continued into Go after a failed frontend build\n' >&2
  exit 1
fi

printf 'PASS: installer source build stops before Go when the frontend build fails\n'

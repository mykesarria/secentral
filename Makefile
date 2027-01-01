# SECENTRAL — Makefile
#
# Targets:
#   make build           — build both binaries
#   make frontend        — type-check and build the Vue interface
#   make frontend-check  — synchronize, verify parity and type-check the interface
#   make build-all       — build Vue plus both Go binaries
#   make format          — apply gofmt to Go sources
#   make check-contracts — validate current API, IPC, SQL and cumulative behavior
#   make docs-generate   — regenerate route, IPC and page inventories
#   make verify          — run the complete validation pipeline
#   make package-source  — create a reproducible source archive
#   make package-release — verify, build and package the source
#
# Requirements: Go 1.25+

BINARY_MANAGER  := dist/secentral-manager
BINARY_DAEMON   := dist/secentral-netdaemon
INSTALL_DIR     := /usr/local/bin
SOCKET_PATH     := /run/secentral/fw-daemon.sock
GROUP           := secentral
WEBUI_DIR       := webui
NPM             ?= npm
GO              ?= go
VERSION         ?= $(shell git describe --tags --always --dirty 2>/dev/null || cat VERSION 2>/dev/null || echo development)
BUILD_TIME      ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
COMMIT          ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)

.PHONY: help build frontend frontend-check frontend-assets-check build-all package-source package-evidence package-release install run-manager run-daemon format format-check check-contracts docs-generate docs-check privacy-check test test-backend test-nftables test-uninstaller test-frontend check-test-only check-fix-scope check-connections-phase1-scope test-frontend-behavior test-frontend-behavior-optional lint verify clean setup-group

help:
	@printf '%s\n' \
	  'SECENTRAL development targets:' \
	  '  make format          Apply gofmt to cmd/ and internal/' \
	  '  make format-check    Check Go formatting without changing files' \
	  '  make check-contracts Validate current routes, IPC, SQL and cumulative invariants' \
	  '  make test-backend    Run Go tests with race detector and coverage' \
	  '  make test-nftables   Load the generated policy in an isolated network namespace' \
	  '  make test-uninstaller Check the uninstaller in isolated namespaces' \
	  '  make test-frontend   Type-check and build the Vue frontend' \
	  '  make check-fix-scope Validate the cumulative technical closure contract for phases 1-6' \
	  '  make test-frontend-behavior Run browser-based functional frontend checks' \
	  '  make test-frontend-behavior-optional Run checks and skip browser stage when unavailable' \
	  '  make frontend-assets-check Validate every embedded JS module dependency' \
	  '  make build           Build Manager and Net-Daemon' \
	  '  make build-all       Build frontend and both Go binaries' \
	  '  make docs-generate   Regenerate architecture inventories' \
	  '  make docs-check      Verify generated inventories are current' \
	  '  make privacy-check   Search the files to publish for secrets and personal data' \
	  '  make verify          Run the full project validation' \
	  '  make package-source  Create a reproducible source package' \
	  '  make package-evidence Package reports and archived references' \
	  '  make package-release Verify and create both delivery packages'

## ── Build ────────────────────────────────────────────────────

build:
	@mkdir -p dist
	CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false \
		-ldflags="-s -w -X main.version=$(VERSION) -X main.buildTime=$(BUILD_TIME) -X main.commit=$(COMMIT)" \
		-o $(BINARY_MANAGER) \
		./cmd/manager
	CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false \
		-ldflags="-s -w" \
		-o $(BINARY_DAEMON) \
		./cmd/netdaemon

frontend:
	cd $(WEBUI_DIR) && $(NPM) ci && $(NPM) run build

frontend-check:
	cd $(WEBUI_DIR) && $(NPM) ci && $(NPM) run typecheck

frontend-assets-check:
	node $(WEBUI_DIR)/tools/build/check-asset-graph.mjs
	node $(WEBUI_DIR)/tools/build/check-embedded-js-syntax.mjs

build-all: frontend build

SOURCE_PACKAGE ?= dist/secentral-$(VERSION)-source.tar.xz
EVIDENCE_PACKAGE ?= dist/secentral-$(VERSION)-evidence.tar.xz

package-source:
	bash scripts/package-source.sh "$(SOURCE_PACKAGE)"

package-evidence:
	bash scripts/package-evidence.sh "$(EVIDENCE_PACKAGE)"

package-release: verify package-source package-evidence


## ── Install ──────────────────────────────────────────────────

install: build setup-group
	install -o root -g $(GROUP) -m 750 $(BINARY_MANAGER) $(INSTALL_DIR)/secentral-manager
	install -o root -g root -m 750 $(BINARY_DAEMON) $(INSTALL_DIR)/secentral-netdaemon
	-setcap -r $(INSTALL_DIR)/secentral-netdaemon 2>/dev/null

	# The Manager is unprivileged and talks to the root Net-Daemon only through
	# the protected UDS. The daemon intentionally has no file capabilities.

	@echo "Installation complete."
	@echo "Use installer/install.sh for the supported systemd deployment."

setup-group:
	@getent group $(GROUP) > /dev/null || groupadd --system $(GROUP)
	@echo "Group '$(GROUP)' ready."

## ── Dev run ──────────────────────────────────────────────────

run-manager: build
	@test -n "$${SECENTRAL_INITIAL_ADMIN_PASSWORD:-}" || { \
		echo "SECENTRAL_INITIAL_ADMIN_PASSWORD is required for the first development startup" >&2; exit 1; \
	}
	SECENTRAL_JWT_SECRET="$${SECENTRAL_JWT_SECRET:-$$(python3 -c 'import secrets; print(secrets.token_hex(32))')}" \
	SECENTRAL_INITIAL_ADMIN_PASSWORD="$${SECENTRAL_INITIAL_ADMIN_PASSWORD}" \
	SECENTRAL_DAEMON_SOCKET=$(SOCKET_PATH) \
	SECENTRAL_LISTEN="127.0.0.1:1699" \
	$(BINARY_MANAGER)

run-daemon: build
	sudo env \
		SECENTRAL_SOCKET=$(SOCKET_PATH) \
		SECENTRAL_MANAGER_UID=$$(id -u) \
		SECENTRAL_MODE_SYSCTL=/tmp/secentral-dev-sysctl.conf \
		$(BINARY_DAEMON)

## ── Quality ──────────────────────────────────────────────────

format:
	gofmt -w cmd internal

format-check:
	@test -z "$$(gofmt -l cmd internal)" || { \
	  echo "Go files require gofmt:" >&2; gofmt -l cmd internal >&2; exit 1; \
	}

check-contracts:
	python3 scripts/check-backend-contracts.py
	python3 scripts/check-audit-traceability.py
	python3 scripts/check-settings-integrity.py
	python3 scripts/check-connections-integrity.py
	python3 scripts/check-ids-integrity.py
	python3 scripts/check-blocklist-intelligence.py
	python3 scripts/check-firewall-integrity.py
	python3 scripts/check-ipc-integrity.py
	python3 scripts/check-host-vm-followup.py
	python3 scripts/check-host-isolation.py
	python3 scripts/check-management-port-migration.py
	python3 scripts/check-install-recovery-integrity.py
	python3 scripts/check-auth-panel-hardening.py
	python3 scripts/check-network-provisioning.py
	python3 scripts/check-operational-integrity.py
	python3 scripts/check-firewall-confirm-and-chart-smoothing.py
	python3 scripts/check-transient-notices.py
	python3 scripts/check-phase8-runtime-followup.py
	python3 scripts/check-security-center-s1.py
	python3 scripts/check-security-center-s2.py
	python3 scripts/check-security-center-s3.py
	python3 scripts/check-security-center-s4.py
	python3 scripts/check-security-center-s5.py
	python3 scripts/check-security-center-s6.py
	python3 scripts/check-security-center-s7.py
	python3 scripts/check-vpn-phase.py
	bash scripts/test-installer-input.sh
	bash scripts/test-installer-port.sh
	bash scripts/test-installer-tls.sh
	bash scripts/test-systemd-units.sh
	bash scripts/test-uninstaller.sh
	python3 scripts/check-phases1-6-closure.py
	python3 scripts/check-source-layout.py
	python3 scripts/generate-architecture-inventory.py --check

docs-generate:
	python3 scripts/generate-architecture-inventory.py

# Needs a Git checkout: reads only the files that would be published.
privacy-check:
	bash scripts/test-check-publication.sh
	python3 scripts/check-publication.py

docs-check:
	python3 scripts/generate-architecture-inventory.py --check
	python3 scripts/check-source-layout.py

test: test-backend

test-backend:
	$(GO) test ./... -race -cover -coverprofile=coverage.out
	$(GO) tool cover -func=coverage.out | tail -1

# Needs unprivileged user namespaces (or root). The host firewall is not touched.
test-nftables:
	$(GO) test -c -o .nftables.test ./internal/netlink
	unshare -rn env SECENTRAL_TEST_NFTABLES=1 ./.nftables.test -test.run TestKernel -test.v; \
	  status=$$?; rm -f .nftables.test; exit $$status

# Needs unprivileged user namespaces; run it as a regular user.
test-uninstaller:
	bash scripts/test-uninstaller.sh
	bash scripts/test-uninstaller-kernel.sh

test-frontend:
	cd $(WEBUI_DIR) && $(NPM) ci && $(NPM) run build

check-fix-scope:
	python3 scripts/check-phases1-6-closure.py

# Compatibility alias: the historical phase-1 whole-tree snapshot is reference-only.
# Current validation must use the cumulative semantic closure instead.
check-connections-phase1-scope: check-fix-scope
	@echo "NOTE: historical Connections phase-1 snapshot retired; current cumulative scope verified"

# Compatibility alias retained for automation written against R12.4.
# It intentionally follows the current cumulative scope rather than a historical phase.
check-test-only: check-fix-scope

test-frontend-behavior: check-fix-scope frontend
	cd $(WEBUI_DIR) && $(NPM) run test:behavior

test-frontend-behavior-optional: check-fix-scope frontend
	cd $(WEBUI_DIR) && $(NPM) run test:behavior:optional

verify:
	bash scripts/verify.sh

lint:
	$(GO) vet ./...
	@which staticcheck > /dev/null && staticcheck ./... || echo "install staticcheck: go install honnef.co/go/tools/cmd/staticcheck@latest"

## ── Clean ────────────────────────────────────────────────────

clean:
	rm -rf dist/ coverage.out

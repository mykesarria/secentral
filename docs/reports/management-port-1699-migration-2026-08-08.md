# SECENTRAL management listener default migration to port 1699

Date: 2026-08-08
Base package: `secentral-dev-0-1-0-host-vm-followup-apt-firewall.tar.xz`

## Scope

This follow-up changes the supported default SECENTRAL Manager HTTPS listener from TCP/8080 to TCP/1699. It does not couple Firewall CRUD to the Manager listener and it does not change any API route, IPC action, DNS, IDS/IPS, NAT, Connections, authentication, or frontend feature contract.

## New installations

- Installer Manager listener default: `0.0.0.0:1699`.
- Source/development fallback: `127.0.0.1:1699`.
- Fresh `def-web` firewall seed: TCP/1699.
- Bootstrap nftables rule, installer health check, installer summary, doctor probe, Makefile development run and Vite API proxy derive/use the effective management port.

## Existing installations

The installer reads `/etc/secentral/manager.env` without sourcing it as shell code.

- Exact legacy installer default `SECENTRAL_LISTEN=0.0.0.0:8080` migrates to `0.0.0.0:1699`.
- Any other existing listener value is preserved.
- `SECENTRAL_LISTEN_ADDR` can explicitly override the installer resolution for a controlled installation.

The Firewall database migration changes only recognizable seeded `def-web` port defaults:

- `8080` -> `1699`
- `80,8080` -> `1699`
- `8080,80` -> `1699`

The migration requires the seeded rule identity and expected management-rule semantics. Operator-customized ports such as `443,80`, custom rule names, or non-PASS repurposing are not overwritten. Source restrictions remain intact when only the default management port is migrated.

If the listener is migrating from 8080 but `def-web` is customized in a way that will not be automatically migrated, the installer emits an explicit warning. It does not add a hidden firewall exception. The operator must allow 1699 directly or use the configured reverse proxy.

## Security and separation of responsibilities

Changing the firewall rule does not rebind or restart the Manager. The listener remains an independent deployment setting through `SECENTRAL_LISTEN`.

Port 1699 is above the privileged-port boundary, so the unprivileged Manager does not need a bind capability solely for this default change.

The previous Debian Host VM APT/systemd transient-service follow-up remains included unchanged.

## Validation performed in the build environment

The final working tree passed:

- `make format-check`
- `make check-contracts`
- `make docs-check`
- `make frontend-assets-check`
- embedded JavaScript ES-module syntax: 21 modules
- frontend functional contracts: 13/13
- installer management-port preflight and migration tests
- shell syntax for installer/scripts
- Python checker syntax
- manual SQLite migration cases proving recognized defaults migrate and customized policy remains unchanged

The full Go suite cannot be rerun in this container because its module cache is incomplete and outbound module downloads are unavailable. The immediately preceding closure package passed `go test ./...` on the user's Debian 13 VM with Go 1.26.5; this new package must rerun that installer gate because `cmd/manager` and `internal/store` changed for the port migration.

## VM acceptance checks

1. Installer reports and persists port 1699 for a legacy default installation.
2. `grep '^SECENTRAL_LISTEN=' /etc/secentral/manager.env` shows `0.0.0.0:1699` unless an explicit custom listener was preserved.
3. `ss -ltnp` shows `secentral-manager` on 1699 and no Manager listener on 8080 after restart.
4. Fresh/default `def-web` policy permits 1699. A customized `def-web` remains customized and is accompanied by the installer warning during listener migration.
5. A new remote HTTPS connection to 1699 succeeds only when firewall policy allows it.
6. A new remote connection to 8080 no longer reaches the Manager after the listener migration.
7. The Dashboard APT update follow-up is retested because this package includes the earlier APT fix.

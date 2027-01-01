# SECENTRAL Phase 8 — Installation, update and recovery integrity

Date: 2026-08-08
Baseline: `secentral-dev-0-1-0-host-vm-followup-port1699.tar.xz`
Scope: installer, systemd, filesystem permissions, management TLS, restart/reboot,
APT update inspection, backup/restore and recovery boundaries.

## Status

Implementation and all checks possible in the development runner are complete.
The remaining gates are runtime-only: full `go test ./...` with the project's Go
1.25+ toolchain/dependency cache, installation on the clean Debian 13 VM,
management TLS/credential startup under PID 1, reboot/restart behavior, APT
refresh through the transient service, and backup/restore on a disposable VM.
Gateway topology behavior remains a separate physical-network validation.

## 1. Installer input validation

The previous wizard silently treated many invalid answers as defaults. This was
unsafe for an installer that changes firewall, DNS and privileged services.

Phase 8 introduces pure validators in `installer/lib/input.sh` and retrying
prompt helpers in the real installer:

- numbered menus accept only displayed numeric indices;
- an empty answer is accepted only when the prompt visibly presents a default;
- S/N prompts accept only recognized yes/no forms (`s/sim/y/yes` and
  `n/nao/não/no`);
- invalid answers are rejected and re-prompted;
- Host interface selection is bounded to actual discovered interfaces;
- Gateway requires at least two interfaces and WAN/LAN must be distinct;
- the LAN default is automatically chosen to differ from the WAN default;
- custom DNS requires a non-empty resolver list;
- unknown CLI flags, positional arguments and missing/empty option values abort;
- `--help` and `--dns-custom` are explicit;
- root privilege is checked before entering the interactive wizard.

The regression test exercises the exact bad inputs observed on the VM (`s` in a
numeric menu and `1` in an S/N prompt) and proves the prompt consumes the invalid
answer and waits for a valid one.

## 2. Management TLS

The previous self-signed certificate already used SANs, `CA:FALSE`, serverAuth,
RSA-3072 and SHA-256, but the source private key was group-readable and the Go
server did not pin the protocol floor explicitly.

Phase 8 keeps the local-appliance self-signed model but tightens its lifecycle:

- OpenSSL profile: RSA-3072, SHA-256, SAN, critical `CA:FALSE`, critical
  digitalSignature/keyEncipherment, serverAuth;
- uses current `-noenc` rather than deprecated `-nodes`;
- certificate/key are generated only when neither exists;
- an incomplete pair is never silently overwritten;
- existing material must parse, be unexpired and have matching public keys;
- warning when the certificate expires within 30 days;
- `/etc/secentral/tls` is `root:root 0700`;
- source private key is `root:root 0600`;
- the unprivileged Manager does not get direct source-key read permission;
- systemd `LoadCredential=` supplies runtime copies to the Manager via `%d`;
- Manager `UMask` is `0077`;
- Go server explicitly sets `MinVersion: tls.VersionTLS12`;
- cipher suites and key-exchange groups stay on Go's maintained defaults rather
  than being pinned to a list that ages with the application.

The private key is intentionally unencrypted on disk because unattended service
startup requires automated access. Its confidentiality boundary is root-only
filesystem ownership plus the systemd service-credential handoff. Deployments
requiring encrypted-at-rest service credentials can later add a TPM/host-bound
`LoadCredentialEncrypted=` policy as an optional platform feature; Phase 8 does
not make TPM availability a requirement.

The certificate is self-signed, therefore it provides encryption/authenticated
key possession but not browser PKI trust. An operator may replace the pair with
one issued by a trusted internal/public CA; the installer preserves operator
material rather than overwriting it.

## 3. systemd and service privilege boundary

Manager remains unprivileged and strongly sandboxed. It has no capability
bounding set or ambient capabilities and retains the existing namespace,
filesystem, kernel and address-family restrictions. The Phase 8 source-tree
systemd test validates the unit directives with `systemd-analyze verify`; the
installer additionally verifies the exact installed units after binaries,
environment files and TLS sources exist.

On this Debian 13 runner, `systemd-analyze security --offline=yes` reports the
Manager at exposure level **1.5 (OK)**. The Net-Daemon remains intentionally root
and scores **8.5 (EXPOSED)** because its job includes nftables/Netlink, systemd,
resolver, hostname/timezone, APT and IDS/DNS maintenance. Phase 8 does not chase
that numeric score by applying speculative syscall/capability restrictions that
could silently break privileged controllers. Its security boundary remains the
strict IPC protocol, SO_PEERCRED authorization, allowlists, specialized
controllers, bounded commands and existing filesystem sandbox.

## 4. Firewall recovery, restart and reboot

A significant finding was the old persistent `/etc/nftables.conf` boot policy:
it used policy ACCEPT until Manager synchronization. A Manager startup failure
could therefore leave the host permissive.

Phase 8 replaces it with a fail-closed recovery bootstrap:

- input policy DROP;
- forward policy DROP;
- output policy ACCEPT;
- loopback allowed;
- established/related allowed;
- invalid state dropped;
- ICMPv4/ICMPv6 allowed for network operation/diagnostics;
- DHCP client traffic allowed;
- no hidden SSH or Web administration rule.

During installation only, a temporary `/run/secentral-install-bootstrap.*.nft`
ruleset preserves the detected SSH port(s), the effective Manager port and
required bootstrap traffic. It is mode 0600 and removed when the installer
exits. `/etc/nftables.conf` is enabled for the next boot but is not restarted in
the middle of installation before SQLite policy reconciliation.

Manager startup remains the canonical reconciliation point for SQLite desired
state. To make an explicit `systemctl restart nftables` safe, Manager and
Net-Daemon now declare `PartOf=nftables.service`. Existing ordering gives:

`nftables -> secentral-netdaemon -> secentral-manager`

so an nftables restart restarts both SECENTRAL services and Manager reconciliation
restores the persisted policy. Stopping nftables intentionally stops those
services as well. Because PartOf is one-way, a later standalone `start nftables`
does not start SECENTRAL; the operator must start/restart the SECENTRAL services
or use a restart operation.

## 5. Filesystem ownership and secret handling

The existing directory model was retained after audit:

- `/etc/secentral`: root-owned, group `secentral`, mode 0750;
- Manager data/log directories: service-owned/grouped, mode 0750;
- `/var/lib/secentral-privileged`: root:root 0700;
- `manager.env` and `daemon.env`: root:`secentral` 0640;
- Net-Daemon binary: root:root 0750 with stale file capabilities removed;
- one-time administrator bootstrap password is removed from `manager.env` after
  the first successful Manager health check;
- TLS source key uses the stricter root-only boundary described above.

No broad chmod/chown relaxation was introduced.

## 6. System update inspection

The Debian 13 VM proved that direct `apt-get update` from the hardened
Net-Daemon execution context could fail during APT's credential transition to
its download sandbox user. The Host-VM follow-up moved the network-facing index
refresh into a bounded transient systemd service. Phase 8 preserves that design
and adds an explicit `--` option terminator before the fixed `/usr/bin/apt-get`
path.

The command path is fixed in code; arguments are fixed by the update handler;
`exec.CommandContext` is used directly; no `/bin/sh -c` or `/bin/bash -c` is in
the privileged APT path. `APT::Sandbox::User=root` is explicitly forbidden by
the Phase 8 checker.

The transient unit remains bounded and noninteractive. Cancellation attempts to
stop the transient APT unit. Update inspection lists pending packages and
simulates a dist-upgrade for security classification; SECENTRAL does not
silently install OS upgrades from the Dashboard.

The source-build fallback remains pinned to Go 1.26.5 and the upstream
linux-amd64 SHA-256:
`5c2c3b16caefa1d968a94c1daca04a7ca301a496d9b086e17ad77bb81393f053`.
Downloads are HTTPS-only with TLS 1.2 minimum and checksum verification before
extraction.

## 7. Backup and restore audit

No production change was required. The existing design passed a second audit:

- configuration-only SQLite snapshot via `VACUUM INTO`;
- telemetry/audit-volume tables removed from the exported copy;
- bounded 32 MiB configuration backup;
- passphrase length 12–128;
- scrypt KDF (`N=32768, r=8, p=1`) to a 256-bit key;
- AES-GCM authenticated encryption;
- random 32-byte salt and random GCM nonce;
- authenticated metadata/AAD and plaintext SHA-256 integrity digest;
- strict single-document JSON decoding and fixed KDF parameters;
- bounded import body;
- SQLite header and `PRAGMA quick_check` validation;
- schema/account/role validation, including at least one active administrator;
- restored users have `auth_version` incremented and lockouts cleared, revoking
  old sessions;
- restore staging file mode 0600, fsync and SHA-256-bound handoff to Net-Daemon;
- Net-Daemon accepts only the fixed restore staging path, rehashes it, stops the
  Manager, preserves the old database, swaps atomically and rolls back/restarts
  on failure.

TLS private material is intentionally not included in the configuration backup.

## 8. Validation completed in this runner

The following were executed after the Phase 8 changes:

- `make format-check`;
- `make check-contracts`;
- `make docs-check`;
- `make frontend-assets-check`;
- frontend functional contracts: 13/13;
- installer shell syntax plus all shell helper/test syntax;
- strict installer input regression test;
- exact TLS-profile generation/inspection and certificate-key validation test;
- source-tree `systemd-analyze verify` test;
- cumulative Phase 1–6 preservation contract;
- Phase 8 installation/update/recovery checker.

Current inventories remain 88 backend routes / 83 API routes, 71 frontend API
calls, 19 Settings RBAC contracts and 35 IPC actions.

A scratch attempt to compile `cmd/manager` and `internal/store` with the local Go
1.23.2 runner could not start because this runner lacks the required external
modules and network access. The production module remains unchanged at Go
1.25+. Full Go compilation/testing therefore remains a Debian 13 VM gate.

## 8.1. Exact package scope versus the port-1699 Host baseline

The final Phase 8 tree was compared byte-for-byte with the immediate
`host-vm-followup-port1699` baseline after removing generated Python caches.
The result is deliberately narrow:

- 536 existing files are byte-for-byte unchanged;
- 9 existing files are modified;
- 7 files are added;
- no file is removed.

Modified files:

- `Makefile`;
- `cmd/manager/main.go`;
- `cmd/netdaemon/diagnostics.go`;
- `configs/systemd/secentral-manager.service`;
- `configs/systemd/secentral-netdaemon.service`;
- `docs/development/validation.md`;
- `docs/generated/http-routes.md`;
- `docs/operations/linux-service-compatibility.md`;
- `installer/install.sh`.

Added files:

- `docs/reports/install-update-recovery-phase8-2026-08-08.md`;
- `installer/lib/input.sh`;
- `installer/lib/tls.sh`;
- `scripts/check-install-recovery-integrity.py`;
- `scripts/test-installer-input.sh`;
- `scripts/test-installer-tls.sh`;
- `scripts/test-systemd-units.sh`.

No Vue view, CSS asset, embedded frontend bundle, SQL schema, DNS/Suricata
controller, Firewall/NAT renderer, or IPC wire-format file changed in this
phase.

## 9. VM gates before closing Phase 8 operationally

On the clean Timeshift snapshot:

1. deliberately enter invalid wizard answers (`s` in interface, `1` in S/N,
   out-of-range menu numbers) and confirm re-prompting;
2. install normally and confirm full `go test ./...` passes;
3. confirm Manager binds TCP/1699 and the TLS source key is root:root 0600;
4. confirm `sudo -u secentral test -r /etc/secentral/tls/server.key` fails;
5. inspect `systemctl show secentral-manager -p LoadCredential`/journal and HTTPS
   startup;
6. confirm TLS 1.0/1.1 handshakes fail and TLS 1.2/1.3 work with appropriate
   clients;
7. reboot and verify the persisted SQLite firewall state is restored;
8. run `systemctl restart nftables` and verify Manager/Net-Daemon restart and the
   desired firewall state returns;
9. force Dashboard APT refresh and confirm no seteuid/setresuid failure;
10. export an encrypted backup and restore it only on a disposable snapshot,
    confirming Manager restart and session invalidation;
11. run `sudo secentral-doctor` after reboot and after restore.

## Official documentation used in the audit

- systemd service credentials: https://github.com/systemd/systemd/blob/main/docs/CREDENTIALS.md
- systemd unit dependencies (`PartOf=`, `After=`): https://github.com/systemd/systemd/blob/main/man/systemd.unit.xml
- systemd execution/sandbox directives: https://github.com/systemd/systemd/blob/main/man/systemd.exec.xml
- Go `crypto/tls`: https://pkg.go.dev/crypto/tls
- OpenSSL `req`: https://docs.openssl.org/3.6/man1/openssl-req/
- Go release history/reproducible builds: https://go.dev/doc/devel/release and https://go.dev/rebuild

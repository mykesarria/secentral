# SECENTRAL — Host VM follow-up: APT refresh and Firewall/Manager boundary

Date: 2026-08-08
Base: `secentral-dev-0-1-0-phases1-6-technical-closure.tar.xz`
Base SHA-256: `5f6cfa3c911483297165be1de56136a34395f4b3d94b7f07ad1430dc4ee9d832`

## Evidence from the Debian 13 Host VM

The closure package installed successfully on Debian GNU/Linux 13 with Go 1.26.5. The installer executed `go test ./...` successfully for the full module, Suricata downloaded and validated its rules, Unbound validated, nftables applied the desired state, and the Phase 6 privileged IPC audit records appeared in the Net-Daemon journal.

Two runtime issues were then demonstrated:

1. A forced Dashboard update check reached APT through the Net-Daemon, but `apt-get update` failed while attempting its UID sandbox transition (`seteuid` / `setresuid`, operation not permitted).
2. Editing the Firewall rule historically named `Anti-Lockout: Painel Web` changed nftables admission ports but did not move the Manager HTTPS listener away from 8080. This exposed a misleading rule name/description: Firewall policy and server listener configuration are separate responsibilities.

## Correction 1 — APT index refresh execution boundary

The Net-Daemon remains hardened with `NoNewPrivileges=yes`. The Debian 13 evidence proves that the direct child execution context rejected APT credential transitions, but it does **not** isolate `NoNewPrivileges` as the sole kernel cause; systemd documents that this flag by itself does not prohibit UID changes. The correction therefore avoids weakening either side and moves only the network-facing refresh into a fresh execution context.

The forced `apt-get update` is no longer executed directly as a child of the long-running Net-Daemon. It is launched through `/usr/bin/systemd-run` as a bounded transient service owned by the system service manager, with:

- `Type=exec` semantics;
- `--wait`, `--pipe`, and `--collect`;
- a 130-second runtime ceiling;
- `PrivateTmp=yes`, `ProtectHome=yes`, and `ProtectSystem=full`;
- explicit noninteractive/C-locale environment;
- normal APT sandboxing preserved (there is no `APT::Sandbox::User=root` override).

If the IPC request context is cancelled, the code explicitly attempts to stop the transient APT unit so a privileged refresh does not intentionally continue after the Manager abandons the operation.

Inventory/list-only APT operations remain on the existing bounded path because the VM failure was specifically demonstrated by the network-facing index refresh.

## Correction 2 — Firewall rule versus Manager listener

The Firewall remains responsible only for packet admission. It does not mutate `SECENTRAL_LISTEN` and does not restart/rebind the Manager when an input rule is edited.

Fresh installations now seed:

- `def-ssh`: **Acesso administrativo SSH**;
- `def-web`: **Acesso ao painel web**, default destination port **8080** only.

The Web description explicitly states that the rule controls Firewall access and does not alter the HTTPS port on which the Manager listens. The stale `Anti-Lockout` labels are removed from fresh seeds.

Existing installations receive a narrow migration that changes only legacy name/description values. Operator-selected ports and the rest of the rule policy are preserved. A regression test seeds legacy rules with SSH 2222 and Web `443, 80` and verifies those ports survive migration unchanged.

The actual listener remains independently configured by `SECENTRAL_LISTEN`; the supported installer default remains `0.0.0.0:8080`.

## Preservation and regression gates

A new explicit approval overlay, `docs/reference/contracts/host-vm-followup-approved.json`, records only the changed SQL fingerprint and declaration replacements for:

- `(*Dispatcher).getSystemUpdates`;
- `(*DB).SeedDefaultFirewallRules`;
- `(*DB).migrate`.

`scripts/check-preserved-contracts.py` now layers this approval after the Phase 6 approval rather than weakening the R11/Phase 6 contract.

A new `scripts/check-host-vm-followup.py`, integrated into `make check-contracts`, verifies the APT transient-service boundary, preservation of the Net-Daemon hardening, absence of an APT sandbox-disable override, cancellation cleanup, fresh Firewall seed semantics, migration port preservation, and separation between Firewall CRUD and `SECENTRAL_LISTEN`.

## Validation completed outside the VM

Passed in the source tree:

- `make format-check`;
- `make check-contracts`;
- `make docs-check`;
- `make frontend-assets-check`;
- 21 embedded JavaScript modules parsed successfully;
- 13/13 frontend functional contracts;
- Connections identity source/compiled contracts;
- Python compilation and shell syntax checks.

The local runner cannot execute the main module's Go tests because its Go toolchain is older than the module requirement and it has no external toolchain/module download path. The closure package itself already passed full `go test ./...` on the user's Debian 13 VM; the new follow-up changes still require the same VM gate.

## VM acceptance for this follow-up

1. Install/build this package and require `go test ./...` to pass during the installer validation stage.
2. In Dashboard, run the forced update check and confirm the previous `seteuid 42` / `setresuid` failure no longer occurs.
3. Confirm the update response is fresh rather than the stale-index fallback.
4. Inspect the journal for the update action and, if needed, the transient `secentral-apt-refresh` service execution.
5. Open Firewall and confirm the legacy Web/SSH rules are relabelled without changing operator-selected ports.
6. Treat Web Firewall ports as admission policy only. A real Manager listener-port change remains a separate configuration concern.

## Deliberately not changed

- No frontend page or embedded asset was rebuilt.
- No Connections, DNS, Suricata, NAT, Network, authentication, or IPC wire-format behavior was changed.
- No automatic Firewall-rule deduplication was added; overlapping operator rules remain explicit policy rather than being silently rewritten.
- No Manager listener-port UI was invented as part of this bugfix.

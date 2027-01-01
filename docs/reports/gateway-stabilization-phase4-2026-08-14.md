# Gateway stabilization Phase 4 — 2026-08-14

## Scope

This phase is a runtime-stability correction pass for the existing Gateway
mode. It does not add zones, multi-WAN, new IDS/IPS topology, advanced NAT, or
other feature expansion. Shared code is corrected when the physical Gateway
test exposes a common root cause, while Host semantics are preserved.

Secondary known corrections in Connections and advanced Unbound policy/tuning
remain deferred until the Gateway dataplane is stable.

## Physical-test findings addressed

### Competing NetworkManager Hotspot ownership

The selected wireless LAN was running a NetworkManager profile with
`ipv4.method=shared`. NetworkManager consequently owned `10.42.0.1/24`, started
its own dnsmasq DHCP server on UDP/67 and provided DHCP/DNS/NAT independently of
SECENTRAL. This conflicts with SECENTRAL ownership of the selected Gateway LAN.

The installer now checks the active NetworkManager profile and UDP/67 during
prerequisites, before APT installs or starts service packages. A shared LAN
profile is rejected with an explicit Layer-2/manual-static remediation message.
A post-package UDP/67 recheck remains to detect races or external changes during
installation.

### DHCP lease database permission and false readiness

The isolated DHCP unit passed `dnsmasq --test` and systemd briefly reported it
active, but dnsmasq then failed after privilege drop while opening
`/var/lib/secentral/dhcp/dnsmasq.leases`. The previous installer verified only
that the directory was writable; it did not repair or verify an existing lease
file.

The installer now creates or repairs the lease file as a regular non-symlink
file, preserves existing lease contents, enforces `dnsmasq:secentral` ownership
and mode `0640`, and verifies file writability as the `dnsmasq` account.

The Net-Daemon also repairs the dedicated lease file before every enable/apply,
rejects unsafe paths, and requires the DHCP service to remain active across a
bounded startup window. A failed transaction that began from an inactive state
now explicitly stops failed/auto-restarting runtime states during rollback so a
restart storm cannot survive a rejected apply.

### Recovery nftables persistence versus systemd sandbox

The live firewall rules passed the connectivity canary, but persisting the
recovery policy failed because the Net-Daemon used `os.CreateTemp("/etc", ...)`
while `/etc` is read-only under its systemd sandbox. Whitelisting the final
`/etc/nftables.conf` file does not grant permission to create a sibling
temporary file in the `/etc` directory.

The mutable recovery/LKG ruleset now lives at
`/var/lib/secentral-privileged/nftables-recovery.conf`, inside the existing
root-only privileged state tree. `/etc/nftables.conf` is a static root-owned
loader that includes this file. Runtime persistence therefore keeps atomic
temp+rename semantics without broadening write access to `/etc`.

### Boot synchronization retry classification

A rfkill-blocked wireless LAN returned `operation not permitted` while the
Manager restored the interface. Such permission errors were retried eight times
and delayed independent NAT/firewall/DHCP reconciliation. Boot synchronization
now treats `operation not permitted` and `permission denied` as structural,
non-transient failures and continues with independent state reconciliation.
The interface remains visibly degraded rather than being silently considered
healthy.

### Installer verification race

The installer previously checked NAT and initial DHCP immediately after the API
became reachable, while Manager boot reconciliation was still running. This
could report missing masquerade/DHCP even though those states were applied
seconds later. Gateway verification now waits a bounded interval for masquerade
and for a syntactically valid, stably active DHCP runtime.

### Suricata package auto-start

On a clean Debian install the package maintainer scripts started the distro
Suricata unit before SECENTRAL had installed its validated configuration and
mask, producing an avoidable restart storm. A temporary runtime systemd mask is
now installed before APT and replaced with the normal persistent SECENTRAL mask
after package installation.

This change addresses package-install lifecycle only. The later dashboard start
failure where the engine stayed active but `suricatasc` could not reach the
command socket still requires a clean post-dataplane retest and Suricata runtime
log inspection; it is not hidden or declared fixed by this phase.

## Validation performed in the build environment

- `bash -n installer/install.sh`: passed.
- `make format-check`: passed.
- `make check-contracts`: passed after regenerating the architecture inventory.
- systemd unit validation included in `make check-contracts`: passed.
- Full Go tests could not run in this build environment because the installed
  Go is 1.23.2 while the project requires Go 1.25+ and the environment cannot
  download the requested toolchain/modules. The physical Debian test machine
  already provides Go 1.26.6 and remains the authoritative build/runtime test
  for this phase.

## Required next physical test

The selected wireless AP must not use `ipv4.method=shared`. It may provide Wi-Fi
association externally, but SECENTRAL must remain the owner of the Gateway LAN
L3 address, DHCP, DNS exposure and NAT/firewall policy. A clean validation run
should verify, in order:

1. installer preflight has no competing UDP/67 owner;
2. recovery policy persists without `/etc` permission errors;
3. Gateway masquerade appears on the selected WAN;
4. `secentral-dhcp` remains `active (running)` rather than `activating
   (auto-restart)`;
5. a LAN client receives the configured SECENTRAL pool, gateway and DNS;
6. client DNS through the Gateway and Internet forwarding work;
7. only after this dataplane is clean, retest Suricata start/readiness;
8. after Gateway stabilization, resume the deferred Connections and Unbound
   precision/tuning corrections.

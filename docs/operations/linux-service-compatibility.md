# Linux service compatibility and runtime ownership

This document describes the installation model used by SECENTRAL on Ubuntu,
Linux Mint, Debian, and derivatives. It requires a base of Debian 13 or Ubuntu
24.04 or later, which provide Suricata 7 or 8 and dnscrypt-proxy.

## Firewall state

SQLite is the source of truth for administrator-managed firewall and NAT rules.
The Manager reads the desired state from `/var/lib/secentral/secentral.db` and
sends typed rule objects over the private Unix socket to the privileged
Net-Daemon. The Net-Daemon compiles those rules and installs the live nftables
state through Netlink.

`/etc/nftables.conf` is a static root-owned loader. It includes the mutable
fail-closed recovery/LKG ruleset from
`/var/lib/secentral-privileged/nftables-recovery.conf`. Keeping the mutable file
in the root-only privileged state tree lets the Net-Daemon replace it atomically
without granting its systemd sandbox write access to the `/etc` directory.
Before the Manager reconciles SQLite, this recovery policy keeps input and
forward at DROP. In Gateway mode it retains the explicitly selected
administrative recovery path and required DHCP control traffic. In Host mode it
does **not** synthesize SSH, WebUI or ICMP access: those paths are present only
when the last confirmed SECENTRAL rules explicitly enabled them. Host DHCP
client replies are interface-scoped and follow the confirmed DHCP rule state.
A narrow immutable ICMPv6 structural path (types 1-4 and 134-136) remains
available for PMTU/error handling, Router Advertisement and Neighbor Discovery;
it does not permit echo-request.
As soon as Manager reconciliation succeeds, the SQLite desired state replaces
the bootstrap in the live kernel while the confirmed recovery/LKG copy is
synchronized atomically.

During a fresh Host installation the temporary runtime ruleset is intentionally
isolated (`INPUT DROP`) and does not open SSH, the Manager port or diagnostic
ICMP. Gateway commissioning keeps only its selected administration interfaces.
The temporary file is removed when the installer exits.

SECENTRAL owns the firewall exclusively. During installation UFW, firewalld and
legacy iptables persistence services, when present, are stopped, disabled and
masked. The validated nftables bootstrap starts with `flush ruleset`, replacing
third-party filter/NAT state instead of attempting an unsafe semantic merge.
Existing SECENTRAL firewall rules remain persisted in SQLite and are not
re-seeded on upgrade. If an in-place Host upgrade sees the same managed
interface and an active ruleset containing only SECENTRAL tables, that live
ruleset is retained until Manager desired-state reconciliation; any non-SECENTRAL
nftables table disables this preservation path and is replaced by the takeover.
Host-level backup or snapshot policy remains an operator responsibility and is
outside the SECENTRAL firewall backup format.

The Manager explicitly waits for `network-online.target` and uses an unlimited
systemd restart window so transient reboot races do not leave the control plane
in a permanent failed state. The Manager and Net-Daemon also declare
`PartOf=nftables.service`. Therefore an
explicit `systemctl restart nftables` also restarts SECENTRAL in the existing
ordering (`nftables -> Net-Daemon -> Manager`), causing the Manager startup
reconciliation to restore the persisted policy instead of leaving the recovery
bootstrap active. Stopping nftables also stops those SECENTRAL services; a
subsequent standalone `start nftables` does not start them because `PartOf=` is
one-way, so use `systemctl restart nftables` for maintenance or start the
SECENTRAL services afterwards.

## Management TLS and credentials

The installer generates a local self-signed management certificate only when no
operator certificate/key pair exists. The certificate contains SAN entries for
the local hostname, loopback addresses and addresses visible at installation
time; it is a leaf (`CA:FALSE`) certificate restricted to server
authentication. Existing material is validated for parseability, expiry and
certificate/private-key match and is never silently overwritten when incomplete
or invalid.

The source private key is stored as `/etc/secentral/tls/server.key`, owned by
`root:root` with mode `0600` inside a `0700` directory. The unprivileged Manager
does not receive direct read permission to that source file. Its systemd unit
uses `LoadCredential=` and `%d` to receive runtime copies of the certificate and
key in the service credential directory. The Manager explicitly refuses TLS
versions below TLS 1.2; cipher suites and key-exchange groups remain on Go's
maintained defaults rather than being frozen in the SECENTRAL configuration.

The generated certificate is self-signed, so browsers will not automatically
trust it. Deployments that require PKI trust should replace the pair with a
certificate issued by their own trusted CA, keeping the same root-only private
key permissions.

## Unbound and systemd-resolved

In host mode Unbound listens only on `127.0.0.1:53` (and `::1` when usable).
It never binds `0.0.0.0:53`. This allows the distribution-provided
systemd-resolved stub to remain on `127.0.0.53:53`.

When DNS protection is enabled from the dashboard:

1. SECENTRAL validates the complete Unbound configuration.
2. Unbound starts and must pass its control-socket readiness check.
3. SECENTRAL configures systemd-resolved to use `127.0.0.1` as its route for
   all DNS domains, or writes a managed `/etc/resolv.conf` on systems without
   systemd-resolved.
4. Only then is Unbound enabled at boot.

When DNS protection is disabled, resolver ownership is restored before Unbound
is stopped. This prevents a machine from being left with a dead local resolver.

Gateway mode can bootstrap an explicit LAN address and, when selected, a static
WAN address/gateway. The installer itself does not edit Netplan/NetworkManager
profiles: it passes the desired first-boot state to the Manager, which persists
it once and lets the privileged Net-Daemon apply SECENTRAL-owned physical
addresses. Choosing **Sistema/DHCP existente** on WAN leaves address ownership
with the distribution network manager. Existing installations default to that
non-owning mode.

## Installer validation behaviour

The interactive wizard is strict: numbered questions accept only displayed
indices (or an explicit Enter default), yes/no questions accept only recognized
S/N forms, Gateway WAN/LAN must be distinct, and unexpected CLI options or
missing option values abort before package/firewall changes. Invalid input is
re-prompted rather than silently converted to a default.

Gateway provisioning additionally validates static WAN CIDR/gateway pairs, LAN
CIDR, WAN/LAN overlap and DHCP pool boundaries before host changes. The
interactive first-install flow defaults management HTTPS to WAN+LAN so the
appliance can be commissioned from upstream; non-interactive installs default
to LAN-only unless `--management-access wan-lan` is explicit.

When release binaries are absent, the installer validates and builds from
source before stopping or reconfiguring existing services. Module download,
checksum verification, the complete Go test suite and both binary builds are
explicit fail-fast stages. A failure in any stage aborts the installation and
cannot be hidden by a later successful command. The installer also runs
`systemd-analyze verify` on the exact installed units after their executables,
environment files and credential sources exist.

The final Unbound smoke test shows bounded attempts for:

1. the `unbound-control` readiness channel;
2. a local answer on `127.0.0.1:53`;
3. an external answer through the selected upstream profile.

This makes a slow Live ISO distinguishable from a stalled command. Exhausting
the attempts increments the validation error count, leaves Unbound
disabled/stopped and makes the installer return a non-zero status.

## Managed Unbound files and RPZ

The installer creates and validates every referenced file before the service may
start:

- `/etc/unbound/unbound.conf.d/secentral.conf`
- `/etc/unbound/unbound.conf.d/secentral-forward.conf`
- `/etc/unbound/unbound.conf.d/secentral-rpz.conf`
- `/var/lib/unbound/secentral/rpz/secentral.rpz`
- `/var/lib/unbound/root.key` when the distribution helper has not created it
- Unbound remote-control keys and certificates

DNS policy is stored as an Unbound Response Policy Zone. The static fragment in
`/etc` points to a generated zone under `/var/lib`; the Net-Daemon writes that
zone atomically and keeps the previous version for rollback. The zone always
exists, even with zero active entries. Older development-build files such as
`/etc/unbound/secentral/blocklist.conf` are removed during installation. See
`docs/features/blocklists.md` for source-format and precedence rules.

## dnsmasq DHCP state and AppArmor

SECENTRAL keeps the isolated dnsmasq lease database under
`/var/lib/secentral/dhcp/dnsmasq.leases` instead of sharing the distribution
default. The generated configuration explicitly sets `user=dnsmasq`; invoking
the binary directly without that directive can make it fall back to its
compiled `nobody` account, which cannot write the database owned by the
dedicated package account. The installer verifies the directory and file as
the `dnsmasq` Unix account.

The isolated systemd unit starts dnsmasq as root so it can initialize DHCP and
then lets the daemon switch to `user=dnsmasq`. dnsmasq opens the lease database
during that privileged startup phase. Because the file already belongs to the
final unprivileged account and is mode `0640`, the unit keeps
`CAP_DAC_OVERRIDE` in its capability bounding set for startup. It is deliberately
absent from `AmbientCapabilities`, so systemd does not grant it as an ambient
privilege to the service process.

Unix ownership alone is not sufficient on Debian/Ubuntu systems where
`/usr/sbin/dnsmasq` is additionally confined by AppArmor: the optional
distribution profile permits its standard lease paths and includes a
site-local extension file.

When that profile exists, the installer manages only a delimited SECENTRAL
block in `/etc/apparmor.d/local/usr.sbin.dnsmasq`, allowing read access to
`/etc/secentral/dnsmasq-dhcp.conf` and read/write access to the dedicated lease
database, then reloads the profile with `apparmor_parser`. Existing
administrator rules in the local include are preserved. AppArmor is not
disabled or placed in complain mode.

## dnstap permissions

The Manager owns `/run/secentral-dnstap/dnstap.sock` as group
`secentral-dnstap`, mode `0660`. The Unbound service receives that group through
a systemd drop-in. On AppArmor-enabled distributions, the installer adds a
local profile rule for the runtime directory and reloads the profile.

The `unbound` user is deliberately not added to the privileged `secentral`
group. It receives access only to the DNS telemetry socket.

Exact RPZ decision telemetry requires Unbound 1.15.0 or newer and a build with
`--enable-dnstap`. The installer enables `rpz-signal-nxdomain-ra` only when
both requirements are met; otherwise it disables the authoritative dnstap
source and keeps cache/statistics fallbacks. This avoids treating every
legitimate upstream NXDOMAIN as a policy block.

## Connection byte and packet counters

SECENTRAL persists and applies:

```text
net.netfilter.nf_conntrack_acct = 1
```

The Net-Daemon also attempts to enable the setting during startup. Accounting
must be enabled before a flow is created; connections already present when the
setting changes can remain at zero until they close and are recreated.

The API exposes `accounting_enabled`. The Connections screen displays a warning
instead of silently presenting zero-byte flows as valid measurements.

## Diagnostics

Run the read-only diagnostic helper after installation:

```bash
sudo secentral-doctor
```

It checks service status, API reachability, SQLite rules, live nftables policy,
Unix-socket ownership, conntrack accounting, Unbound configuration, DNS
listeners, dnstap access, and recent service errors.

# Gateway stabilization Phase 5.3 — dnsmasq AppArmor lease access

> Superseded diagnosis (2026-08-17): the AppArmor allowance remains a valid
> compatibility safeguard when the optional dnsmasq profile is installed, but
> it was not the cause on the clean Debian 13 test host. The profile was absent
> and the installer therefore skipped this conditional integration. The
> persistent denial was caused by dnsmasq falling back to the `nobody` runtime
> account; see Phase 5.4.

## Scope

This is a narrow runtime fix discovered by the clean Debian 13 Gateway
installation after the Phase 5.2 build corrections. No Host behavior,
Connections semantics, advanced Unbound tuning, zones, VLANs or Suricata
runtime design is changed.

## Physical-test result

The Phase 5.2 source built and tested successfully with Go 1.26.6. The
installer then validated the generated firewall, Unbound, LAN address, Gateway
masquerade and IPv4 forwarding. The remaining installation validation failure
was the initial LAN DHCP service.

`secentral-dhcp.service` passed `dnsmasq --test` and was briefly started, but
dnsmasq exited after dropping privileges because it could not open or create
`/var/lib/secentral/dhcp/dnsmasq.leases`. The installer had already repaired
the file to `dnsmasq:secentral` mode `0640` and verified writability as the
`dnsmasq` Unix account, which excluded the earlier ordinary ownership failure.

## Root cause

Debian 13 ships an AppArmor dnsmasq profile that permits the distribution lease
database but does not know SECENTRAL's dedicated `/var/lib/secentral/dhcp`
state path. The profile exposes a site-local include specifically for local
policy extensions. Because the SECENTRAL systemd service executes the same
`/usr/sbin/dnsmasq` binary, the AppArmor path policy still applies even though
the service has the correct Unix ownership and a matching systemd
`ReadWritePaths` allowance.

## Fix

The installer now adds a delimited SECENTRAL block to
`/etc/apparmor.d/local/usr.sbin.dnsmasq` when the distribution profile exists.
The block grants only:

- read access to `/etc/secentral/dnsmasq-dhcp.conf`;
- directory lookup/read access to `/var/lib/secentral/dhcp/`;
- read/write access to `/var/lib/secentral/dhcp/dnsmasq.leases`.

The installer then reloads the existing dnsmasq AppArmor profile with
`apparmor_parser`. It preserves administrator additions outside the managed
block and does not disable AppArmor. Systems without that profile are
unchanged.

## Expected physical retest

After reinstalling or applying the local AppArmor rule, `secentral-dhcp` must
remain `active (running)`, be enabled for boot, bind UDP/67 on the managed LAN,
and hand a client an address from the configured pool with gateway/DNS
`192.168.10.1`.

# Gateway stabilization Phase 5.4 — dedicated dnsmasq runtime identity

> Follow-up (2026-08-17): the explicit `user=dnsmasq` correction was present in
> the next physical installation, but a second access barrier remained in the
> systemd capability bounding set. See Phase 5.5.

## Physical-test result

The clean Debian 13 Gateway installation still failed its initial LAN DHCP
reconciliation. `dnsmasq --test` accepted the generated configuration and the
installer verified that the `dnsmasq` Unix account could write both the state
directory and `/var/lib/secentral/dhcp/dnsmasq.leases`. At service startup,
however, dnsmasq reported `Permission denied` for that lease database.

The installer output confirmed the Unbound AppArmor extension but contained no
equivalent dnsmasq confirmation. This is expected when the optional
`/etc/apparmor.d/usr.sbin.dnsmasq` profile is absent, and rules out AppArmor as
the cause on this host.

## Root cause

SECENTRAL invokes `/usr/sbin/dnsmasq` directly from its isolated systemd unit.
The generated configuration did not select a runtime user, so the Debian 13
binary used its compiled `nobody` default after startup. The installer and
Net-Daemon intentionally keep the isolated lease database owned by the
dedicated `dnsmasq` package account. As a result, the preflight check exercised
one account while the real daemon attempted the write as another.

`dnsmasq --test` validates configuration syntax but does not reproduce opening
the lease database after the daemon drops privileges, so it could not detect
this mismatch.

## Fix

The managed dnsmasq configuration now emits `user=dnsmasq` explicitly before
the DHCP settings. This makes the daemon runtime identity match the ownership
contract enforced by both the installer and Net-Daemon without granting the
shared `nobody` account access to SECENTRAL state.

The conditional AppArmor site-local extension remains in place for systems
where the distribution dnsmasq profile is installed. Static and Go tests now
assert the explicit runtime identity so a future generator change cannot
silently reintroduce the mismatch.

## Expected physical retest

After reinstalling, `secentral-dhcp.service` must stay `active (running)`, be
enabled for boot, bind UDP/67 only on the managed LAN, and issue a client lease
from the configured pool with gateway and DNS set to the SECENTRAL LAN address.

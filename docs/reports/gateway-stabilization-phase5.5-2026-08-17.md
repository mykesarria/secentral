# Gateway stabilization Phase 5.5 — dnsmasq privileged lease open

## Physical-test result

The next clean Debian 13 Gateway installation included the Phase 5.4 runtime
identity fix and explicitly reported that no dnsmasq AppArmor profile was
installed. The generated configuration passed `dnsmasq --test`, but the real
service still received `Permission denied` while opening
`/var/lib/secentral/dhcp/dnsmasq.leases`.

The installer had verified the path as the `dnsmasq` account. The lease file was
`dnsmasq:secentral` mode `0640`, its directory was owned by `dnsmasq`, and the
systemd unit exposed that directory through `ReadWritePaths`. These results
excluded the generated user, ordinary path ownership, AppArmor and the systemd
mount namespace as the remaining causes.

## Root cause

dnsmasq begins as root to initialize its privileged DHCP resources and opens
the lease database before completing its transition to the configured
`dnsmasq` account. SECENTRAL's systemd unit restricted the process with an
explicit `CapabilityBoundingSet` that omitted `CAP_DAC_OVERRIDE`.

On Linux, UID 0 bypasses discretionary file permissions through capabilities.
With DAC override removed, the startup process could not open a mode `0640`
file owned by the future `dnsmasq` UID, despite the path being writable once the
UID transition completed. The distribution AppArmor dnsmasq policy also lists
`capability dac_override`, consistent with this startup requirement.

## Fix

`CAP_DAC_OVERRIDE` is now included only in the DHCP service capability bounding
set. It is not added to `AmbientCapabilities`, so systemd does not grant it as
an ambient privilege. Manager and Net-Daemon privileges are unchanged.

Static checks assert both halves of this boundary: DAC override must be present
for privileged startup and must remain absent from the ambient set. The
installer now also prioritizes the concrete permission-denied journal entry
instead of reporting only systemd's later generic `Failed with result` line.

## Expected physical retest

After reinstalling, `secentral-dhcp.service` must remain active and enabled,
bind UDP/67 on the managed LAN, preserve the generated configuration, and issue
a client lease from the configured pool.

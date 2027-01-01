# Suricata runtime startup fix — 2026-08-20

## Scope

This change fixes the Suricata service startup path used by SECENTRAL in both
passive IDS and inline IPS modes. It does **not** change nftables/NFQUEUE policy,
queue fail-open/fail-closed semantics, Suricata rule content, or the Host/Gateway
responsibility boundary.

## Evidence from the failing appliance

The physical/dev appliance showed two different failure shapes:

- IDS starts exited immediately after printing Suricata `USAGE`. The generated
  systemd unit consumed `$SURICATA_CAPTURE_ARGS`, but SECENTRAL wrote an empty
  value for IDS. A live capture engine therefore was never selected.
- IPS starts selected NFQUEUE successfully and remained alive until the
  SECENTRAL 60-second readiness timeout, but the expected command socket
  `/run/suricata/secentral-command.socket` was not available to `suricatasc`.
- The operator-facing error sometimes appended the NFQ shutdown statistic
  `Errors 0`. That line is a healthy counter, not a Suricata startup error; the
  diagnostic extractor was matching the bare substring `error`.

An older workaround added `--unix-socket` to `ExecStart`. That must not be used
for the managed live service: on the affected Suricata 7 runtime it changes the
reported capture mode to `UNIX_SOCKET`, so readiness correctly rejects it as
neither AF_PACKET nor NFQ.

## Fix

### IDS capture selection

`SURICATA_CAPTURE_ARGS` is now explicit in IDS:

```text
SURICATA_CAPTURE_ARGS="--af-packet"
```

Suricata therefore uses the interfaces from the managed `af-packet` YAML
section. IPS continues to use:

```text
SURICATA_CAPTURE_ARGS="-q 0"
```

### Command socket

The managed YAML pins:

```yaml
unix-command:
  enabled: yes
  filename: /run/suricata/secentral-command.socket
```

The systemd `ExecStart` reinforces those two existing scalar configuration
values with `--set`:

```text
--set unix-command.enabled=yes
--set unix-command.filename=/run/suricata/secentral-command.socket
```

This is deliberately different from `--unix-socket`: `--set` only overrides
configuration values and does not select the UNIX_SOCKET packet-processing
runmode.

### Diagnostics

`recentSuricataFailure` now accepts structured Error/Warning/Fatal/Critical and
ERRCODE markers rather than searching for the bare word `error`. Consequently,
NFQ statistics such as `Errors 0` are no longer presented as the cause of a
startup failure. A regression test covers this exact line from the appliance.

## Files changed

- `internal/suricata/manager.go`
- `internal/suricata/control.go`
- `internal/template/writer.go`
- `cmd/netdaemon/suricata_runtime.go`
- `installer/install.sh`
- `internal/suricata/manager_test.go`
- `internal/template/writer_test.go`
- `cmd/netdaemon/suricata_runtime_test.go`
- IDS/Security Center static contract checks and security documentation

## Required appliance retest

This repository can validate generation and contracts, but it cannot prove the
physical packet-capture/control-socket lifecycle without a Linux appliance with
Suricata, nftables/NFQUEUE and the real interfaces. Retest both modes after
installing the rebuilt SECENTRAL package.

Useful observations after applying IDS:

```bash
sudo systemctl show suricata -p Environment -p ExecStart
sudo systemctl status suricata --no-pager
sudo ls -l /run/suricata/secentral-command.socket
sudo suricatasc /run/suricata/secentral-command.socket -c uptime
sudo suricatasc /run/suricata/secentral-command.socket -c capture-mode
sudo tail -n 80 /var/log/secentral/suricata.log
```

Expected `capture-mode` in IDS: `AF_PACKET_DEV` (or an AF_PACKET-labelled value).

After changing SECENTRAL to IPS and starting Suricata, repeat the same checks.
Expected `capture-mode`: `NFQ`.

Also verify that Gateway traffic still traverses queue 0 according to the
existing SECENTRAL nftables policy and that Host mode has no Gateway regression.
A behavior found in one mode must not be presumed exclusive to that mode.

# SECENTRAL — IDS/IPS Phase 3.1: resilient Suricata source catalog

Date: 2026-08-07

## Scope

This corrective phase is intentionally narrow. It follows Phase 3 and addresses the real-world failure observed with Suricata 7.0.3 / suricata-update 1.3.0 when the online OISF source index cannot be refreshed because of TLS interception or another network failure.

It does **not** disable TLS verification, replace current source IDs with obsolete names, or redesign the IDS/IPS page.

## Reproduced failure

The installed system reported all enabled source cards with the same daemon error ending in:

```text
suricata-update enable-source ptrules/open failed
Unknown source: ptrules/open
```

The failure had two independent causes in SECENTRAL:

1. `UpdateRules` attempted `update-sources`, tolerated its failure, but then blindly executed `enable-source` / `disable-source` for every source in the SECENTRAL allowlist. If the packaged/bundled suricata-update catalog was older than the online OISF index, a newer source such as `ptrules/open` aborted the complete update.
2. The Manager copied the one global daemon error into `LastError` for every enabled source. Consequently `et/open` and `oisf/trafficid` appeared to have the `ptrules/open` failure as well.

## Corrected source-catalog behavior

`internal/suricata/manager.go` now:

- attempts `suricata-update update-sources` first;
- if the online index cannot be refreshed, records a degraded warning rather than assuming the remote catalog is available;
- enumerates the effective local catalog with `suricata-update list-sources`;
- enables/disables only sources actually present in that catalog;
- skips a selected source that is unavailable locally and returns a source-specific warning;
- retains strict failures for unexpected command errors (permissions, process failures, validation failures, etc.);
- falls back to individual source validation if `list-sources` itself cannot be enumerated;
- requires at least one selected source to remain effectively available;
- keeps the Phase 3 candidate validation and last-known-good shrink guard;
- preserves `local.rules`, including SID `9900001`, during degraded feed updates.

Therefore a stale local catalog no longer turns one optional source into a global 502 by itself.

## Corrected Manager attribution

`internal/api/ids.go` now separates:

- source-specific warnings/errors, stored on the corresponding source card only;
- global update warnings, stored under `suricata_update_warnings` and surfaced once in the IDS/IPS overview.

A warning that explicitly mentions `ptrules/open` is no longer copied to `et/open` or `oisf/trafficid`.

When a degraded update succeeds:

- sources actually used receive `LastUpdated`;
- a skipped source keeps a source-specific `LastError` and is not falsely marked updated;
- catalog/feed-health warnings remain visible globally.

## Why `ptrules/open` is not removed

The current OISF source index contains `ptrules/open`, and the official Suricata rule-management workflow expects `update-sources` to refresh the master source index before `list-sources` / `enable-source` are used for additional rulesets. The reported `Unknown source` is therefore consistent with a stale local/bundled index after the online catalog refresh failed; it is not evidence that the SECENTRAL source ID should be renamed or deleted.

## IDS capture diagnosis remains independent

This correction fixes source-management integrity. It does not declare the IDS capture path healthy merely because a rule update succeeds.

Phase 3 already exposes EVE capture telemetry (`runtime.capture`) and maintains the local DoT canary rule SID `9900001`. Those remain the deterministic checks for:

- packets reaching Suricata;
- fresh EVE stats;
- kernel capture drops;
- alerts emitted by the engine.

External feed availability and packet capture are deliberately treated as separate health dimensions.

## Tests added

### `internal/suricata/manager_test.go`

- parses only recognized source IDs from `list-sources` output;
- simulates an unavailable online index and an old bundled catalog that lacks `ptrules/open`;
- verifies that an available source still updates successfully;
- verifies degraded/source warnings;
- verifies the managed DoT canary survives the degraded update.

### `internal/api/ids_helpers_test.go`

- verifies a `ptrules/open` warning is attributed only to that source;
- verifies global catalog warnings remain global;
- verifies source-specific warnings are not duplicated as global banners.

### Static integrity checker

`scripts/check-ids-integrity.py` now requires the catalog-discovery, unknown-source fallback, effective-source and per-source warning invariants.

## Validation performed in this environment

Passed:

- `make check-contracts`
- `make docs-check`
- 88 backend routes / 83 API routes preserved
- 35 IPC actions preserved
- API/IPC/SQL/frontend preservation contract
- Settings integrity
- Connections integrity
- IDS/IPS integrity
- frontend functional contracts: 13/13
- Connections identity source and compiled contract
- frontend asset graph
- installer `bash -n`
- `gofmt` on all changed Go files

The host environment has Go 1.23.2 while the project requires Go 1.25.0+. For the isolated `internal/suricata` package, a scratch copy with only the `go` directive lowered to the installed toolchain successfully executed its tests, including the new stale-catalog integration test. The actual source package retains `go 1.25.0`; the user's installation environment has previously demonstrated Go 1.26.0 and will execute the normal full test suite.

## Expected behavior on the Fortigate network

On the same intercepted network, a rules update should no longer fail merely because `ptrules/open` is absent from the bundled local catalog. Instead:

- available local sources continue through candidate generation and validation;
- `ptrules/open` receives its own unavailable-local-catalog warning;
- the online catalog failure is shown once as a degraded global warning;
- the previous valid production ruleset remains protected by the last-known-good guard.

A 502 may still be returned for a **real safety failure**, for example if the degraded candidate is dramatically smaller than a previously healthy ruleset and the last-known-good guard refuses activation. Such an error is intentional and should explicitly state that the previous rules were preserved.

## When a firewall-free network is useful

Testing without the Fortigate is useful **after** this correction to verify external catalog/feed reachability. It is not required to diagnose the SECENTRAL bug reproduced above, and it is not required to prove Suricata packet capture because the local SID `9900001` canary does not depend on external feeds.

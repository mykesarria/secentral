#!/usr/bin/env python3
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def require(haystack: str, needle: str, label: str, errors: list[str]) -> None:
    if needle not in haystack:
        errors.append(f"missing {label}: {needle}")


def forbid(haystack: str, needle: str, label: str, errors: list[str]) -> None:
    if needle in haystack:
        errors.append(f"forbidden {label}: {needle}")


def main() -> None:
    errors: list[str] = []
    unit = text("configs/systemd/secentral-netdaemon.service")
    diag = text("cmd/netdaemon/diagnostics.go")
    updates = text("cmd/netdaemon/updates.go")
    fw = text("internal/store/firewall.go")
    sqlite = text("internal/store/sqlite.go")
    fw_tests = text("internal/store/sqlite_firewall_test.go")
    manager = text("cmd/manager/main.go")
    installer = text("installer/install.sh")

    # Debian 13 VM regression: keep the daemon hardened, but do not execute the
    # network-facing apt-get update as a direct child of that sandbox.
    require(unit, "NoNewPrivileges=yes", "Net-Daemon hardening", errors)
    require(updates, "runAPTRefreshCommand(updateCtx", "transient APT refresh path", errors)
    forbid(updates, 'runAPTCommand(updateCtx, "apt-get"', "direct forced apt-get update", errors)
    for marker in (
        'systemdRunPath    = "/usr/bin/systemd-run"',
        'aptRefreshUnit    = "secentral-apt-refresh"',
        '"--service-type=exec"',
        '"--property=NoNewPrivileges=no"',
        '"--property=PrivateTmp=yes"',
        '"--property=ProtectHome=yes"',
        '"--property=ProtectSystem=full"',
        '"--setenv=DEBIAN_FRONTEND=noninteractive"',
        '"--setenv=APT_LISTCHANGES_FRONTEND=none"',
        '"--setenv=LC_ALL=C"',
        '"--wait"',
        '"--pipe"',
        '"--collect"',
    ):
        require(diag, marker, "APT transient-service boundary", errors)
    forbid(diag, "APT::Sandbox::User=root", "APT sandbox disablement", errors)
    require(diag, '"systemctl", "stop", aptRefreshUnit+".service"', "APT cancellation cleanup", errors)

    # Firewall rule semantics: the seeded rules are operator policy, not a
    # listener configuration mechanism and not immutable anti-lockout rules.
    require(fw, 'ID: "def-ssh"', "seeded SSH rule", errors)
    require(fw, 'Name: "Acesso administrativo SSH"', "SSH management label", errors)
    require(fw, 'ID: "def-web"', "seeded web rule", errors)
    require(fw, 'Name: "Acesso ao painel web"', "web management label", errors)
    require(fw, "Controla o firewall; não altera a porta HTTPS em que o Manager escuta.", "firewall/listener boundary description", errors)
    forbid(fw, "Anti-Lockout:", "legacy anti-lockout label in fresh seeds", errors)

    # Existing installations keep operator-selected policy. A later approved
    # default-port migration may move only recognized legacy SECENTRAL defaults.
    require(sqlite, "UPDATE firewall_rules", "legacy firewall relabel migration", errors)
    require(sqlite, "name='Anti-Lockout: SSH'", "legacy SSH migration guard", errors)
    require(sqlite, "name='Anti-Lockout: Painel Web'", "legacy web migration guard", errors)
    require(fw_tests, "TestMigrateRelabelsLegacyAntiLockoutRulesWithoutOverwritingOperatorPorts", "migration port-preservation regression test", errors)
    require(fw_tests, 'ssh.Name != "Acesso administrativo SSH" || ssh.DstPort != "2222"', "SSH custom-port preservation assertion", errors)
    require(fw_tests, 'web.Name != "Acesso ao painel web" || web.DstPort != "443, 80"', "web custom-port preservation assertion", errors)

    # The actual HTTPS listener remains an independent Manager deployment
    # setting. Firewall CRUD must not mutate SECENTRAL_LISTEN.
    require(manager, 'getenv("SECENTRAL_LISTEN",', "Manager listener environment boundary", errors)
    require(installer, "SECENTRAL_LISTEN=${LISTEN_ADDR}", "persisted Manager listener", errors)
    forbid(fw, "SECENTRAL_LISTEN", "firewall/listener coupling", errors)
    forbid(sqlite, "SECENTRAL_LISTEN", "database migration/listener coupling", errors)

    if errors:
        for error in errors:
            print(f"FAIL: {error}")
        raise SystemExit(1)

    print("PASS: Debian Host VM follow-up invariants (APT sandbox boundary + firewall/listener separation) hold")


if __name__ == "__main__":
    main()

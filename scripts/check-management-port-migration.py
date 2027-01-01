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
    manager = text("cmd/manager/main.go")
    installer = text("installer/install.sh")
    preflight = text("installer/lib/preflight.sh")
    firewall = text("internal/store/firewall.go")
    sqlite = text("internal/store/sqlite.go")
    store_tests = text("internal/store/sqlite_firewall_test.go")
    installer_tests = text("scripts/test-installer-port.sh")
    doctor = text("scripts/doctor.sh")
    makefile = text("Makefile")
    vite = text("webui/vite.config.ts")

    require(manager, 'getenv("SECENTRAL_LISTEN", "127.0.0.1:1699")', "Manager 1699 fallback", errors)
    require(installer, 'DEFAULT_LISTEN_ADDR="0.0.0.0:1699"', "installer 1699 default", errors)
    require(installer, 'LEGACY_DEFAULT_LISTEN_ADDR="0.0.0.0:8080"', "explicit legacy default", errors)
    require(installer, 'resolve_manager_listen_addr "${CONFIG_DIR}/manager.env"', "upgrade listener resolver", errors)
    require(installer, 'MIGRATING_LEGACY_LISTENER=true', "legacy-listener migration evidence", errors)
    require(installer, 'def-web is customized', "custom firewall migration warning", errors)
    require(installer, 'and will be preserved', "operator firewall preservation warning", errors)
    require(installer, 'MANAGER_PORT="$(secentral_listen_port "$LISTEN_ADDR")"', "derived manager port", errors)
    require(installer, 'tcp dport ${MANAGER_PORT} counter accept', "dynamic bootstrap firewall port", errors)
    require(installer, 'https://127.0.0.1:${MANAGER_PORT}/api/auth/login', "dynamic installer health-check", errors)
    require(installer, 'https://<IP>:${MANAGER_PORT}/app/', "dynamic installer summary", errors)
    forbid(installer, 'tcp dport 8080 accept', "legacy bootstrap firewall port", errors)
    forbid(installer, 'https://127.0.0.1:8080/api/auth/login', "legacy health-check port", errors)

    require(preflight, "resolve_manager_listen_addr()", "pure listener migration helper", errors)
    require(preflight, '"$existing" == "$legacy_default"', "legacy-only listener migration guard", errors)
    require(installer_tests, "installer management-listener default migration", "listener migration regression test", errors)
    require(installer_tests, "0.0.0.0:7443", "custom listener preservation test", errors)

    require(firewall, 'ID: "def-web"', "default web firewall rule", errors)
    require(firewall, 'DstPort: "1699"', "fresh firewall 1699 rule", errors)
    require(sqlite, "SET dst_port='1699'", "legacy firewall default port migration", errors)
    require(sqlite, "IN ('8080','80,8080','8080,80')", "recognized legacy firewall defaults", errors)
    require(sqlite, "created_by='system'", "system-seed firewall migration guard", errors)
    require(store_tests, "TestMigrateMovesOnlyRecognizedLegacyWebDefaultsTo1699", "legacy firewall migration regression test", errors)
    require(store_tests, 'web.DstPort != "443, 80"', "custom firewall port preservation", errors)

    require(doctor, "MANAGER_LISTEN", "doctor effective listener discovery", errors)
    require(doctor, 'MANAGER_PORT=${MANAGER_LISTEN##*:}', "doctor derived listener port", errors)
    require(doctor, 'https://127.0.0.1:${MANAGER_PORT}/', "doctor dynamic manager probe", errors)

    require(makefile, 'SECENTRAL_LISTEN="127.0.0.1:1699"', "development Manager port", errors)
    require(vite, "target: 'http://127.0.0.1:1699'", "Vite API proxy port", errors)

    if errors:
        print("Management-port migration verification failed:")
        for error in errors:
            print(f"- {error}")
        raise SystemExit(1)

    print("PASS: default Manager listener migrated to 1699 while explicit operator listeners and custom firewall policy are preserved")


if __name__ == "__main__":
    main()

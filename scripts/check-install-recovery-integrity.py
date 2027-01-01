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
    installer = text("installer/install.sh")
    input_lib = text("installer/lib/input.sh")
    tls_lib = text("installer/lib/tls.sh")
    manager = text("cmd/manager/main.go")
    manager_unit = text("configs/systemd/secentral-manager.service")
    daemon_unit = text("configs/systemd/secentral-netdaemon.service")
    backup = text("internal/api/settings_backup.go")
    daemon_main = text("cmd/netdaemon/main.go")
    updates = text("cmd/netdaemon/diagnostics.go")

    # Installer input must fail closed rather than silently choosing defaults.
    require(installer, '. "${SCRIPT_DIR}/lib/input.sh"', "input validation library", errors)
    require(installer, "prompt_menu_choice()", "validated menu prompt", errors)
    require(installer, "prompt_yes_no()", "validated yes/no prompt", errors)
    require(installer, 'error "Unknown option: $1"', "strict CLI unknown-option rejection", errors)
    require(installer, "require_option_value", "CLI missing-value rejection", errors)
    require(installer, "Gateway WAN and LAN interfaces must be different", "gateway interface separation", errors)
    require(installer, "secentral_interface_exists", "interface existence validation", errors)
    require(input_lib, "secentral_parse_menu_choice", "pure menu parser", errors)
    require(input_lib, "secentral_parse_yes_no", "pure yes/no parser", errors)
    forbid(installer, '*) warn "Unknown argument:', "legacy permissive CLI parser", errors)
    require(installer, 'step "Installing build prerequisites"', "non-daemon build prerequisite stage", errors)
    require(installer, 'step "Validating SECENTRAL build"', "source validation stage", errors)
    require(installer, 'dnsmasq-base        # dnsmasq binary only', "service-free dnsmasq package dependency", errors)
    build_pos = installer.find('step "Validating SECENTRAL build"')
    services_pos = installer.find('step "Installing system packages"')
    if build_pos < 0 or services_pos < 0 or build_pos > services_pos:
        errors.append("source validation must run before service packages are installed")

    # TLS: modern OpenSSL syntax, explicit Go TLS floor, and root-only source
    # material delivered through systemd service credentials.
    require(installer, "-newkey rsa:3072 -sha256 -noenc -days 825", "TLS generation profile", errors)
    forbid(installer, "-sha256 -nodes", "deprecated OpenSSL -nodes generation", errors)
    require(installer, 'install -d -o root -g root -m 0700 "$TLS_DIR"', "root-only TLS directory", errors)
    require(installer, 'chmod 0600 "$TLS_KEY"', "root-only TLS private key", errors)
    require(installer, "secentral_tls_pair_valid", "existing TLS pair validation", errors)
    require(tls_lib, "openssl x509 -in \"$cert\" -noout -checkend 0", "TLS expiry validation", errors)
    require(tls_lib, "openssl pkey -in \"$key\" -noout -check", "private key validation", errors)
    require(manager_unit, "LoadCredential=secentral-tls-cert:/etc/secentral/tls/server.crt", "certificate credential", errors)
    require(manager_unit, "LoadCredential=secentral-tls-key:/etc/secentral/tls/server.key", "private-key credential", errors)
    require(manager_unit, "Environment=SECENTRAL_TLS_KEY=%d/secentral-tls-key", "runtime key credential path", errors)
    require(manager, "tls.Config{MinVersion: tls.VersionTLS12}", "explicit TLS 1.2 minimum", errors)
    forbid(installer, "SECENTRAL_TLS_KEY=${TLS_KEY}", "persistent private-key path in manager.env", errors)

    # Persistent firewall policy must fail closed during boot while retaining a
    # narrow recovery path so a Manager startup failure does not require console
    # access. SQLite desired state still replaces the bootstrap after startup.
    require(installer, "SECENTRAL recovery bootstrap", "persistent recovery ruleset", errors)
    require(installer, "type filter hook input priority 0; policy drop;", "fail-closed boot input", errors)
    require(installer, "type filter hook forward priority 0; policy drop;", "fail-closed boot forward", errors)
    require(installer, "secentral-install-bootstrap", "temporary installer firewall", errors)
    require(installer, "recovery SSH continuity", "persistent SSH recovery continuity", errors)
    require(installer, "tcp dport ${MANAGER_PORT} counter accept  # recovery Manager continuity", "persistent Manager recovery continuity", errors)
    require(manager, "persistent nftables recovery bootstrap is fail-closed", "boot reconciliation model", errors)
    require(installer, "sqlite3 -cmd '.timeout 2000'", "SQLite firewall verification busy timeout", errors)
    require(installer, "No firewall rules found in SQLite after waiting for Manager bootstrap", "firewall bootstrap verification retry", errors)

    # systemd files are verified before loading. Preserve the already-audited
    # Manager and Net-Daemon sandbox boundaries rather than weakening them.
    require(installer, "systemd-analyze verify", "systemd unit verification", errors)
    for marker in (
        "NoNewPrivileges=yes",
        "PrivateTmp=yes",
        "ProtectHome=yes",
    ):
        require(manager_unit, marker, f"Manager hardening {marker}", errors)
        require(daemon_unit, marker, f"Net-Daemon hardening {marker}", errors)
    require(manager_unit, "ProtectSystem=strict", "Manager strict filesystem sandbox", errors)
    require(manager_unit, "CapabilityBoundingSet=", "Manager empty capability bounding set", errors)
    require(daemon_unit, "ProtectSystem=full", "Net-Daemon filesystem sandbox", errors)
    forbid(manager_unit, "PartOf=nftables.service", "Manager lifecycle coupling to nftables", errors)
    forbid(daemon_unit, "PartOf=nftables.service", "Net-Daemon lifecycle coupling to nftables", errors)
    require(daemon_unit, "After=nftables.service", "nftables -> Net-Daemon start ordering without network-online", errors)
    forbid(daemon_unit, "nss-lookup.target", "resolver ordering cycle through Unbound and Manager", errors)
    forbid(daemon_unit, "network-online.target", "Net-Daemon boot dependency on external network readiness", errors)
    require(daemon_unit, "Before=secentral-manager.service", "Net-Daemon -> Manager start ordering", errors)
    require(manager_unit, "After=nftables.service secentral-netdaemon.service", "Manager boot ordering", errors)
    forbid(manager_unit, "network-online.target", "Manager boot dependency on external network readiness", errors)
    require(manager_unit, "StartLimitIntervalSec=0", "Manager unlimited recovery restart window", errors)
    require(manager_unit, "Restart=on-failure", "Manager failure-only restart policy", errors)
    require(daemon_unit, "StartLimitIntervalSec=0", "Net-Daemon unlimited recovery restart window", errors)
    require(daemon_unit, "Restart=on-failure", "Net-Daemon failure-only restart policy", errors)

    # Source-build bootstrap is pinned to the verified upstream Go archive.
    require(installer, 'GO_BOOTSTRAP_VERSION="1.26.5"', "pinned Go bootstrap version", errors)
    require(installer, 'GO_BOOTSTRAP_SHA256="5c2c3b16caefa1d968a94c1daca04a7ca301a496d9b086e17ad77bb81393f053"', "pinned Go bootstrap checksum", errors)
    require(installer, "--proto '=https' --tlsv1.2", "HTTPS-only Go bootstrap download", errors)

    # Directory/secret ownership invariants.
    for marker in (
        'install -d -o root -g "$SECENTRAL_GROUP" -m 0750 "$CONFIG_DIR"',
        'install -d -o "$SECENTRAL_USER" -g "$SECENTRAL_GROUP" -m 0751 "$DATA_DIR"',
        'install -d -o "$SECENTRAL_USER" -g "$SECENTRAL_GROUP" -m 0750 "$LOG_DIR"',
        'install -d -o dnsmasq -g "$SECENTRAL_GROUP" -m 0750 "${DATA_DIR}/dhcp"',
        'runuser -u dnsmasq -- test -w "${DATA_DIR}/dhcp"',
        'install -d -o root -g root -m 0700 "$PRIVILEGED_DATA_DIR"',
        'chmod 640 "${CONFIG_DIR}/manager.env"',
        'chmod 640 "${CONFIG_DIR}/daemon.env"',
    ):
        require(installer, marker, "filesystem permission invariant", errors)

    # Updates retain the privileged boundary introduced by the Host VM follow-up.
    require(updates, 'systemdRunPath    = "/usr/bin/systemd-run"', "transient APT execution", errors)
    require(updates, '"--property=ProtectSystem=full"', "APT transient filesystem sandbox", errors)
    require(updates, '"--",\n\t\taptPath', "explicit systemd-run option terminator before fixed APT path", errors)
    forbid(updates, "APT::Sandbox::User=root", "APT sandbox disablement", errors)
    forbid(updates, '"/bin/sh"', "shell in privileged APT execution path", errors)
    forbid(updates, '"/bin/bash"', "shell in privileged APT execution path", errors)

    # Backup/restore: authenticated encryption, bounded input, database
    # validation, session revocation, fsync/staging and hash-bound root handoff.
    for marker in (
        "scrypt.Key",
        "cipher.NewGCM",
        "rand.Read(salt)",
        "rand.Read(nonce)",
        "DisallowUnknownFields",
        "http.MaxBytesReader",
        "PRAGMA quick_check",
        "backup does not contain an active administrator",
        "auth_version=COALESCE(auth_version,1)+1",
        'tmp.Chmod(0600)',
        "tmp.Sync()",
        "ExpectedSHA256",
        'stagePath := h.dbPath + ".restore.pending"',
    ):
        require(backup, marker, "backup/restore invariant", errors)
    require(daemon_main, '"restore_database"', "privileged restore action", errors)

    # The one-time administrator bootstrap secret must be scrubbed after first
    # successful Manager start.
    require(installer, "One-time administrator bootstrap secret removed from manager.env", "bootstrap-secret cleanup", errors)

    if errors:
        print("Phase 8 installation/update/recovery verification failed:")
        for error in errors:
            print(f"- {error}")
        raise SystemExit(1)

    print("PASS: installer validation, TLS credentials, fail-closed reboot with recovery access, systemd, permissions, updates and backup/restore invariants hold")


if __name__ == "__main__":
    main()

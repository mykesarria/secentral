# Inventário IPC gerado

Gerado por `scripts/generate-architecture-inventory.py`. Não editar manualmente.

Total: **56 ações**.

| Ação | Clientes Manager | Dispatcher Net-Daemon | Estado |
|---|---|---|---|
| `apply_dhcp` | `internal/ipc/client.go:316` | `cmd/netdaemon/dispatcher.go:497` | ok |
| `apply_general_settings` | `internal/ipc/client.go:429` | `cmd/netdaemon/dispatcher.go:218` | ok |
| `apply_nat` | `internal/ipc/client.go:227` | `cmd/netdaemon/dispatcher.go:170` | ok |
| `apply_rules` | `internal/ipc/client.go:174` | `cmd/netdaemon/dispatcher.go:32` | ok |
| `apply_suricata` | `internal/ipc/client.go:354` | `cmd/netdaemon/dispatcher.go:617` | ok |
| `apply_virtual_interface` | `internal/ipc/client.go:300` | `cmd/netdaemon/dispatcher.go:438` | ok |
| `apply_vpn_config` | `internal/ipc/client.go:688` | `cmd/netdaemon/dispatcher.go:259` | ok |
| `black` | — | `cmd/netdaemon/dispatcher.go:791` | orphan |
| `cancel_rules` | `internal/ipc/client.go:215` | `cmd/netdaemon/dispatcher.go:29` | ok |
| `confirm_rules` | `internal/ipc/client.go:204` | `cmd/netdaemon/dispatcher.go:26` | ok |
| `connectivity_test` | `internal/ipc/client.go:744` | `cmd/netdaemon/dispatcher.go:310` | ok |
| `control_service` | `internal/ipc/client.go:446` | `cmd/netdaemon/dispatcher.go:231` | ok |
| `control_vpn` | `internal/ipc/client.go:718` | `cmd/netdaemon/dispatcher.go:259` | ok |
| `create_vlan` | `internal/ipc/client.go:292` | `cmd/netdaemon/dispatcher.go:406` | ok |
| `delete_virtual_interface` | `internal/ipc/client.go:304` | `cmd/netdaemon/dispatcher.go:454` | ok |
| `delete_vlan` | `internal/ipc/client.go:296` | `cmd/netdaemon/dispatcher.go:422` | ok |
| `ensure_unbound` | `internal/ipc/client.go:483` | `cmd/netdaemon/dispatcher.go:286` | ok |
| `generate_vpn_peer_identity` | `internal/ipc/client.go:703` | `cmd/netdaemon/dispatcher.go:259` | ok |
| `get_audit_journal` | `internal/ipc/client.go:655` | `cmd/netdaemon/dispatcher.go:262` | ok |
| `get_chkrootkit_status` | `internal/ipc/client.go:621` | `cmd/netdaemon/dispatcher.go:254` | ok |
| `get_connections` | `internal/ipc/client.go:266` | `cmd/netdaemon/dispatcher.go:363` | ok |
| `get_dns_cache` | `internal/ipc/client.go:817` | `cmd/netdaemon/dispatcher.go:696` | ok |
| `get_dns_stats` | `internal/ipc/client.go:945` | `cmd/netdaemon/dispatcher.go:689` | ok |
| `get_firewall_status` | `internal/ipc/client.go:239` | `cmd/netdaemon/dispatcher.go:133` | ok |
| `get_lynis_status` | `internal/ipc/client.go:587` | `cmd/netdaemon/dispatcher.go:254` | ok |
| `get_managed_services` | `internal/ipc/client.go:500` | `cmd/netdaemon/dispatcher.go:247` | ok |
| `get_metrics` | `internal/ipc/client.go:254`<br>`internal/ipc/client_test.go:202`<br>`internal/ipc/client_test.go:256` | `cmd/netdaemon/dispatcher.go:349` | ok |
| `get_network_state` | `internal/ipc/client.go:277` | `cmd/netdaemon/dispatcher.go:390` | ok |
| `get_suricata_alerts` | `internal/ipc/client.go:335` | `cmd/netdaemon/dispatcher.go:606` | ok |
| `get_suricata_runtime` | `internal/ipc/client.go:320` | `cmd/netdaemon/dispatcher.go:603` | ok |
| `get_system_updates` | `internal/ipc/client.go:780` | `cmd/netdaemon/dispatcher.go:336` | ok |
| `get_tetragon_events` | `internal/ipc/client.go:535` | `cmd/netdaemon/dispatcher.go:254` | ok |
| `get_tetragon_overview` | `internal/ipc/client.go:518` | `cmd/netdaemon/dispatcher.go:254` | ok |
| `get_vpn_overview` | `internal/ipc/client.go:673` | `cmd/netdaemon/dispatcher.go:259` | ok |
| `preview_rules` | `internal/ipc/client.go:189` | `cmd/netdaemon/dispatcher.go:23` | ok |
| `reconcile_unbound` | `internal/ipc/client.go:463` | `cmd/netdaemon/dispatcher.go:273` | ok |
| `reload_unbound` | `internal/ipc/client.go:830` | `cmd/netdaemon/dispatcher.go:669` | ok |
| `replace_routes` | `internal/ipc/client.go:312` | `cmd/netdaemon/dispatcher.go:485` | ok |
| `restart_core_services` | `internal/ipc/client.go:456` | `cmd/netdaemon/dispatcher.go:241` | ok |
| `restore_database` | `internal/ipc/client.go:759` | `cmd/netdaemon/dispatcher.go:314` | ok |
| `run_chkrootkit_scan` | `internal/ipc/client.go:638` | `cmd/netdaemon/dispatcher.go:254` | ok |
| `run_diagnostic` | `internal/ipc/client.go:729` | `cmd/netdaemon/dispatcher.go:299` | ok |
| `run_lynis_audit` | `internal/ipc/client.go:604` | `cmd/netdaemon/dispatcher.go:254` | ok |
| `run_maintenance` | `internal/ipc/client.go:798` | `cmd/netdaemon/dispatcher.go:325` | ok |
| `run_tetragon_probe` | `internal/ipc/client.go:552` | `cmd/netdaemon/dispatcher.go:254` | ok |
| `service_status` | — | `cmd/netdaemon/dispatcher.go:707` | orphan |
| `set_interface` | `internal/ipc/client.go:308` | `cmd/netdaemon/dispatcher.go:471` | ok |
| `set_ip_forward` | — | `cmd/netdaemon/dispatcher.go:204` | orphan |
| `start_suricata` | `internal/ipc/client.go:362` | `cmd/netdaemon/dispatcher.go:617` | ok |
| `start_unbound` | `internal/ipc/client.go:920` | `cmd/netdaemon/dispatcher.go:657` | ok |
| `stop_suricata` | `internal/ipc/client.go:370` | `cmd/netdaemon/dispatcher.go:630` | ok |
| `stop_unbound` | `internal/ipc/client.go:932` | `cmd/netdaemon/dispatcher.go:681` | ok |
| `update_blocklists` | `internal/ipc/client.go:886` | `cmd/netdaemon/dispatcher.go:720` | ok |
| `update_suricata_rules` | `internal/ipc/client.go:385` | `cmd/netdaemon/dispatcher.go:644` | ok |
| `update_tetragon_policy` | `internal/ipc/client.go:569` | `cmd/netdaemon/dispatcher.go:254` | ok |
| `white` | — | `cmd/netdaemon/dispatcher.go:786` | orphan |

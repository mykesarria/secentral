// Package store provides SQLite-backed persistence.
//
// This file owns database construction, migration and lifecycle; domain methods live in sibling files.
package store

import (
	"database/sql"
	"fmt"
	"github.com/secentral/secentral/internal/api"
	_ "modernc.org/sqlite"
	"strings"
	"sync"
	"time"
)

// DB wraps *sql.DB with domain-specific methods.
type DB struct {
	db                     *sql.DB
	auditMu                sync.Mutex
	auditIntegrityCachedAt time.Time
	auditIntegrityCached   api.SettingsAuditIntegrity
}

// RawDB returns the underlying *sql.DB for operations that need direct access
// (e.g. VACUUM). Use with care — prefer domain methods for normal queries.
func (s *DB) RawDB() *sql.DB { return s.db }

// Open opens (or creates) the SQLite database at the given path.
// All tables are created on first run via schema migration.
func Open(path string) (*DB, error) {
	db, err := sql.Open("sqlite", path+"?_journal_mode=WAL&_foreign_keys=on")
	if err != nil {
		return nil, fmt.Errorf("open db: %w", err)
	}
	db.SetMaxOpenConns(1) // SQLite is single-writer
	s := &DB{db: db}
	if err := s.migrate(); err != nil {
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return s, nil
}
func (s *DB) Close() error { return s.db.Close() }

// ── Schema ────────────────────────────────────────────────────

func (s *DB) migrate() error {
	_, err := s.db.Exec(`
	CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY);

	CREATE TABLE IF NOT EXISTS firewall_rules (
		id          TEXT PRIMARY KEY,
		priority    INTEGER NOT NULL DEFAULT 100,
		name        TEXT NOT NULL,
		description TEXT,
		chain       TEXT NOT NULL CHECK(chain IN ('input','forward','output')),
		family      TEXT NOT NULL DEFAULT 'any' CHECK(family IN ('any','ipv4','ipv6')),
		protocol    TEXT NOT NULL,
		src_addr    TEXT NOT NULL DEFAULT 'any',
		dst_addr    TEXT NOT NULL DEFAULT 'any',
		src_port    TEXT,
		dst_port    TEXT,
		action      TEXT NOT NULL CHECK(action IN ('pass','drop','reject')),
		enabled     INTEGER NOT NULL DEFAULT 1,
		created_at  TEXT NOT NULL,
		updated_at  TEXT NOT NULL,
		created_by  TEXT NOT NULL,
		system_match TEXT NOT NULL DEFAULT ''
	) STRICT;

	CREATE TABLE IF NOT EXISTS nat_rules (
		id          TEXT PRIMARY KEY,
		name        TEXT NOT NULL,
		protocol    TEXT NOT NULL,
		interface   TEXT NOT NULL,
		ext_port    TEXT NOT NULL,
		int_ip      TEXT NOT NULL,
		int_port    TEXT NOT NULL,
		enabled     INTEGER NOT NULL DEFAULT 1,
		created_at  TEXT NOT NULL,
		created_by  TEXT NOT NULL
	) STRICT;

	CREATE TABLE IF NOT EXISTS users (
		id            TEXT PRIMARY KEY,
		username      TEXT UNIQUE NOT NULL,
		password_hash TEXT NOT NULL,
		role          TEXT NOT NULL CHECK(role IN ('admin','operator','readonly')),
		created_at    TEXT NOT NULL,
		last_login    TEXT,
		must_change_password INTEGER NOT NULL DEFAULT 0
	) STRICT;

	CREATE TABLE IF NOT EXISTS auth_refresh_sessions (
		token_hash   TEXT PRIMARY KEY,
		user_id      TEXT NOT NULL,
		auth_version INTEGER NOT NULL,
		expires_at   TEXT NOT NULL,
		created_at   TEXT NOT NULL,
		last_activity TEXT NOT NULL,
		FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
	) STRICT;
	CREATE INDEX IF NOT EXISTS idx_auth_refresh_sessions_user
	ON auth_refresh_sessions(user_id);

	CREATE TABLE IF NOT EXISTS config (
		key   TEXT PRIMARY KEY,
		value TEXT NOT NULL
	) STRICT;

	CREATE TABLE IF NOT EXISTS settings_audit (
		id             INTEGER PRIMARY KEY AUTOINCREMENT,
		ts             TEXT NOT NULL,
		actor_id       TEXT NOT NULL DEFAULT '',
		actor_username TEXT NOT NULL DEFAULT '',
		action         TEXT NOT NULL,
		target_type    TEXT NOT NULL DEFAULT '',
		target_id      TEXT NOT NULL DEFAULT '',
		client_ip      TEXT NOT NULL DEFAULT '',
		request_id     TEXT NOT NULL DEFAULT '',
		outcome        TEXT NOT NULL DEFAULT 'success',
		previous_hash  TEXT NOT NULL DEFAULT '',
		event_hash     TEXT NOT NULL DEFAULT '',
		details        TEXT NOT NULL DEFAULT '{}'
	) STRICT;

	CREATE INDEX IF NOT EXISTS idx_settings_audit_ts
	ON settings_audit(ts DESC);

	CREATE TABLE IF NOT EXISTS blocklists (
		id          TEXT PRIMARY KEY,
		name        TEXT NOT NULL,
		url         TEXT NOT NULL,
		category    TEXT NOT NULL,  -- 'dns' or 'ip'
		description TEXT DEFAULT '',
		format      TEXT DEFAULT '',
		enabled     INTEGER NOT NULL DEFAULT 1,
		last_fetched TEXT,
		entry_count INTEGER DEFAULT 0
	) STRICT;

	CREATE TABLE IF NOT EXISTS dns_overrides (
		id          TEXT PRIMARY KEY,
		domain      TEXT NOT NULL,
		type        TEXT NOT NULL CHECK(type IN ('white','black')),
		created_at  TEXT NOT NULL,
		created_by  TEXT NOT NULL,
		UNIQUE(domain, type)
	) STRICT;

	CREATE TABLE IF NOT EXISTS connection_logs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ts TEXT NOT NULL, -- ISO8601 timestamp of when flow ended
		first_seen TEXT NOT NULL DEFAULT '',
		last_seen TEXT NOT NULL DEFAULT '',
		mode TEXT NOT NULL DEFAULT '',
		direction TEXT NOT NULL DEFAULT '',
		protocol TEXT NOT NULL,
		src TEXT NOT NULL,
		src_port TEXT NOT NULL,
		dst TEXT NOT NULL,
		dst_port TEXT NOT NULL,
		client_ip TEXT NOT NULL DEFAULT '',
		client_port TEXT NOT NULL DEFAULT '',
		remote_ip TEXT NOT NULL DEFAULT '',
		remote_port TEXT NOT NULL DEFAULT '',
		service_port TEXT NOT NULL DEFAULT '',
		dst_host TEXT NOT NULL,
		domain TEXT NOT NULL DEFAULT '',
		remote_host TEXT NOT NULL DEFAULT '',
		remote_host_source TEXT NOT NULL DEFAULT '',
		remote_host_confidence TEXT NOT NULL DEFAULT '',
		remote_host_observed_at TEXT NOT NULL DEFAULT '',
		local_host TEXT NOT NULL DEFAULT '',
		dns_aliases TEXT NOT NULL DEFAULT '[]',
		dns_query_type TEXT NOT NULL DEFAULT '',
		dns_source TEXT NOT NULL DEFAULT '',
		dns_confidence TEXT NOT NULL DEFAULT '',
		dns_observed_at TEXT NOT NULL DEFAULT '',
		service TEXT NOT NULL DEFAULT '',
		process_pid INTEGER NOT NULL DEFAULT 0,
		process_uid INTEGER NOT NULL DEFAULT 0,
		process_name TEXT NOT NULL DEFAULT '',
		process_user TEXT NOT NULL DEFAULT '',
		state TEXT NOT NULL,
		ttl INTEGER NOT NULL,
		bytes_up INTEGER NOT NULL,
		bytes_dn INTEGER NOT NULL,
		nat INTEGER NOT NULL DEFAULT 0
	) STRICT;

	CREATE TABLE IF NOT EXISTS firewall_events (
		id TEXT PRIMARY KEY,
		sequence INTEGER NOT NULL DEFAULT 0,
		first_seen TEXT NOT NULL,
		last_seen TEXT NOT NULL,
		mode TEXT NOT NULL DEFAULT '',
		direction TEXT NOT NULL DEFAULT '',
		family TEXT NOT NULL DEFAULT '',
		protocol TEXT NOT NULL DEFAULT '',
		src TEXT NOT NULL DEFAULT '',
		src_port TEXT NOT NULL DEFAULT '',
		dst TEXT NOT NULL DEFAULT '',
		dst_port TEXT NOT NULL DEFAULT '',
		client_ip TEXT NOT NULL DEFAULT '',
		client_port TEXT NOT NULL DEFAULT '',
		remote_ip TEXT NOT NULL DEFAULT '',
		remote_port TEXT NOT NULL DEFAULT '',
		service_port TEXT NOT NULL DEFAULT '',
		input_interface TEXT NOT NULL DEFAULT '',
		output_interface TEXT NOT NULL DEFAULT '',
		chain TEXT NOT NULL DEFAULT '',
		action TEXT NOT NULL DEFAULT '',
		rule_id TEXT NOT NULL DEFAULT '',
		rule_name TEXT NOT NULL DEFAULT '',
		reason TEXT NOT NULL DEFAULT '',
		kind TEXT NOT NULL DEFAULT '',
		label TEXT NOT NULL DEFAULT '',
		tcp_flags TEXT NOT NULL DEFAULT '',
		icmp_type INTEGER NOT NULL DEFAULT -1,
		icmp_code INTEGER NOT NULL DEFAULT -1,
		event_count INTEGER NOT NULL DEFAULT 1,
		bytes INTEGER NOT NULL DEFAULT 0
	) STRICT;

	CREATE TABLE IF NOT EXISTS dashboard_metric_samples (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ts INTEGER NOT NULL,
		cpu_percent REAL NOT NULL DEFAULT 0,
		memory_percent REAL NOT NULL DEFAULT 0,
		disk_percent REAL NOT NULL DEFAULT 0,
		rx_mbps REAL NOT NULL DEFAULT 0,
		tx_mbps REAL NOT NULL DEFAULT 0,
		lan_rx_mbps REAL NOT NULL DEFAULT 0,
		lan_tx_mbps REAL NOT NULL DEFAULT 0,
		traffic_available INTEGER NOT NULL DEFAULT 0,
		rx_bytes INTEGER NOT NULL DEFAULT 0,
		tx_bytes INTEGER NOT NULL DEFAULT 0,
		lan_traffic_available INTEGER NOT NULL DEFAULT 0,
		lan_rx_bytes INTEGER NOT NULL DEFAULT 0,
		lan_tx_bytes INTEGER NOT NULL DEFAULT 0,
		disk_read_mbps REAL NOT NULL DEFAULT 0,
		disk_write_mbps REAL NOT NULL DEFAULT 0,
		conntrack_total INTEGER NOT NULL DEFAULT 0,
		dns_available INTEGER NOT NULL DEFAULT 0,
		dns_blocked_total INTEGER NOT NULL DEFAULT 0,
		dns_allowed_total INTEGER NOT NULL DEFAULT 0,
		dns_blocked INTEGER NOT NULL DEFAULT 0,
		dns_allowed INTEGER NOT NULL DEFAULT 0
	) STRICT;

	CREATE TABLE IF NOT EXISTS network_interface_profiles (
		name TEXT PRIMARY KEY,
		role TEXT NOT NULL DEFAULT 'unassigned',
		display_name TEXT NOT NULL DEFAULT '',
		link_managed INTEGER NOT NULL DEFAULT 0,
		admin_up INTEGER NOT NULL DEFAULT 1,
		mtu INTEGER NOT NULL DEFAULT 0,
		address_mode TEXT NOT NULL DEFAULT 'system',
		ipv4_json TEXT NOT NULL DEFAULT '[]',
		ipv6_json TEXT NOT NULL DEFAULT '[]',
		updated_at TEXT NOT NULL
	) STRICT;

		CREATE TABLE IF NOT EXISTS network_vlans (
			name TEXT PRIMARY KEY,
			parent TEXT NOT NULL,
			vlan_id INTEGER NOT NULL CHECK(vlan_id BETWEEN 1 AND 4094),
			mtu INTEGER NOT NULL DEFAULT 1500,
			ipv4_json TEXT NOT NULL DEFAULT '[]',
			ipv6_json TEXT NOT NULL DEFAULT '[]',
			admin_up INTEGER NOT NULL DEFAULT 1,
			updated_at TEXT NOT NULL
		) STRICT;

		CREATE TABLE IF NOT EXISTS network_virtual_interfaces (
			name TEXT PRIMARY KEY,
			kind TEXT NOT NULL CHECK(kind IN ('bridge','dummy')),
			members_json TEXT NOT NULL DEFAULT '[]',
			mtu INTEGER NOT NULL DEFAULT 1500,
			ipv4_json TEXT NOT NULL DEFAULT '[]',
			ipv6_json TEXT NOT NULL DEFAULT '[]',
			admin_up INTEGER NOT NULL DEFAULT 1,
			updated_at TEXT NOT NULL
		) STRICT;

	CREATE TABLE IF NOT EXISTS network_routes (
		id TEXT PRIMARY KEY,
		family TEXT NOT NULL CHECK(family IN ('ipv4','ipv6')),
		destination TEXT NOT NULL,
		gateway TEXT NOT NULL DEFAULT '',
		interface TEXT NOT NULL,
		metric INTEGER NOT NULL DEFAULT 100,
		enabled INTEGER NOT NULL DEFAULT 1,
		description TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	) STRICT;

	CREATE TABLE IF NOT EXISTS network_gateways (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL,
		family TEXT NOT NULL CHECK(family IN ('ipv4','ipv6')),
		address TEXT NOT NULL,
		interface TEXT NOT NULL,
		metric INTEGER NOT NULL DEFAULT 100,
		enabled INTEGER NOT NULL DEFAULT 1,
		description TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	) STRICT;

	CREATE UNIQUE INDEX IF NOT EXISTS idx_network_gateways_name
		ON network_gateways(name COLLATE NOCASE);

	CREATE TABLE IF NOT EXISTS dhcp_config (
		id INTEGER PRIMARY KEY CHECK(id = 1),
		enabled INTEGER NOT NULL DEFAULT 0,
		interface TEXT NOT NULL DEFAULT '',
		range_start TEXT NOT NULL DEFAULT '',
		range_end TEXT NOT NULL DEFAULT '',
		netmask TEXT NOT NULL DEFAULT '255.255.255.0',
		gateway TEXT NOT NULL DEFAULT '',
		dns_json TEXT NOT NULL DEFAULT '[]',
		domain TEXT NOT NULL DEFAULT 'lan',
		lease_time_minutes INTEGER NOT NULL DEFAULT 720,
		authoritative INTEGER NOT NULL DEFAULT 1,
		updated_at TEXT NOT NULL
	) STRICT;

	CREATE TABLE IF NOT EXISTS dhcp_scopes (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL,
		enabled INTEGER NOT NULL DEFAULT 1,
		interface TEXT NOT NULL,
		range_start TEXT NOT NULL,
		range_end TEXT NOT NULL,
		netmask TEXT NOT NULL DEFAULT '255.255.255.0',
		gateway TEXT NOT NULL,
		dns_json TEXT NOT NULL DEFAULT '[]',
		domain TEXT NOT NULL DEFAULT 'lan',
		lease_time_minutes INTEGER NOT NULL DEFAULT 720,
		authoritative INTEGER NOT NULL DEFAULT 1,
		ipv6_mode TEXT NOT NULL DEFAULT 'off',
		ipv6_range_start TEXT NOT NULL DEFAULT '',
		ipv6_range_end TEXT NOT NULL DEFAULT '',
		ipv6_prefix_length INTEGER NOT NULL DEFAULT 64,
		ipv6_dns_json TEXT NOT NULL DEFAULT '[]',
		updated_at TEXT NOT NULL
	) STRICT;

	CREATE TABLE IF NOT EXISTS dhcp_reservations (
		id TEXT PRIMARY KEY,
		scope_id TEXT NOT NULL DEFAULT '',
		hostname TEXT NOT NULL DEFAULT '',
		mac TEXT NOT NULL UNIQUE,
		client_id TEXT NOT NULL DEFAULT '',
		ipv4 TEXT NOT NULL UNIQUE,
		duid TEXT NOT NULL DEFAULT '',
		ipv6 TEXT NOT NULL DEFAULT '',
		device_type TEXT NOT NULL DEFAULT 'generic',
		comment TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	) STRICT;

	CREATE TABLE IF NOT EXISTS network_devices (
		mac TEXT PRIMARY KEY,
		hostname TEXT NOT NULL DEFAULT '',
		custom_name TEXT NOT NULL DEFAULT '',
		vendor TEXT NOT NULL DEFAULT '',
		device_type TEXT NOT NULL DEFAULT 'generic',
		interface TEXT NOT NULL DEFAULT '',
		ipv4 TEXT NOT NULL DEFAULT '',
		ipv6_json TEXT NOT NULL DEFAULT '[]',
		source TEXT NOT NULL DEFAULT 'neighbor',
		confidence TEXT NOT NULL DEFAULT 'low',
		first_seen TEXT NOT NULL,
		last_seen TEXT NOT NULL
	) STRICT;

	CREATE TABLE IF NOT EXISTS lynis_scan_runs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		status TEXT NOT NULL,
		started_at TEXT NOT NULL,
		completed_at TEXT NOT NULL,
		duration_ms INTEGER NOT NULL,
		version TEXT NOT NULL DEFAULT '',
		operating_mode TEXT NOT NULL CHECK(operating_mode IN ('host','gateway')),
		hardening_index INTEGER NOT NULL,
		tests_performed INTEGER NOT NULL,
		warning_count INTEGER NOT NULL,
		suggestion_count INTEGER NOT NULL,
		report_bytes INTEGER NOT NULL,
		notice TEXT NOT NULL DEFAULT '',
		error_code TEXT NOT NULL DEFAULT '',
		error_message TEXT NOT NULL DEFAULT ''
	) STRICT;

	CREATE TABLE IF NOT EXISTS lynis_findings (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		run_id INTEGER NOT NULL,
		ordinal INTEGER NOT NULL,
		kind TEXT NOT NULL CHECK(kind IN ('warning','suggestion')),
		test_id TEXT NOT NULL DEFAULT '',
		message TEXT NOT NULL DEFAULT '',
		context TEXT NOT NULL DEFAULT '',
		solution TEXT NOT NULL DEFAULT '',
		FOREIGN KEY(run_id) REFERENCES lynis_scan_runs(id) ON DELETE CASCADE
	) STRICT;

	CREATE TABLE IF NOT EXISTS lynis_report_entries (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		run_id INTEGER NOT NULL,
		ordinal INTEGER NOT NULL,
		field_key TEXT NOT NULL,
		field_value TEXT NOT NULL DEFAULT '',
		FOREIGN KEY(run_id) REFERENCES lynis_scan_runs(id) ON DELETE CASCADE
	) STRICT;

	CREATE TABLE IF NOT EXISTS chkrootkit_scan_runs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		status TEXT NOT NULL,
		started_at TEXT NOT NULL,
		completed_at TEXT NOT NULL,
		duration_ms INTEGER NOT NULL,
		version TEXT NOT NULL DEFAULT '',
		operating_mode TEXT NOT NULL CHECK(operating_mode IN ('host','gateway')),
		tests_checked INTEGER NOT NULL,
		clean_count INTEGER NOT NULL,
		signal_count INTEGER NOT NULL,
		incomplete_count INTEGER NOT NULL,
		output_bytes INTEGER NOT NULL,
		notice TEXT NOT NULL DEFAULT '',
		error_code TEXT NOT NULL DEFAULT '',
		error_message TEXT NOT NULL DEFAULT ''
	) STRICT;

	CREATE TABLE IF NOT EXISTS chkrootkit_findings (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		run_id INTEGER NOT NULL,
		ordinal INTEGER NOT NULL,
		kind TEXT NOT NULL CHECK(kind IN ('infected_indicator','vulnerable_disabled','packet_sniffer','warning','suspicious','not_tested','not_found')),
		test_name TEXT NOT NULL DEFAULT '',
		message TEXT NOT NULL DEFAULT '',
		FOREIGN KEY(run_id) REFERENCES chkrootkit_scan_runs(id) ON DELETE CASCADE
	) STRICT;

	-- S6 exposes a read-only cross-source projection for local scanner findings.
	-- Rows remain one observation per source run; deduplication/correlation is S7.
	DROP VIEW IF EXISTS security_findings;
	CREATE VIEW security_findings AS
	SELECT
		'lynis:' || lr.id || ':' || lf.ordinal AS finding_id,
		'lynis' AS source,
		'posture' AS class,
		CASE lf.kind WHEN 'warning' THEN 'medium' ELSE 'low' END AS severity,
		CASE lf.kind WHEN 'warning' THEN 'review_required' ELSE 'advisory' END AS status,
		lf.kind AS category,
		CASE WHEN lf.test_id <> '' THEN lf.test_id ELSE 'Lynis ' || lf.kind END AS title,
		lf.message AS description,
		lf.context AS resource,
		lf.solution AS recommendation,
		lr.completed_at AS observed_at,
		'local_host' AS scope,
		'run:' || lr.id || '#' || lf.ordinal AS source_ref
	FROM lynis_findings lf
	JOIN lynis_scan_runs lr ON lr.id = lf.run_id
	UNION ALL
	SELECT
		'chkrootkit:' || cr.id || ':' || cf.ordinal AS finding_id,
		'chkrootkit' AS source,
		'compromise_indicator' AS class,
		CASE cf.kind
			WHEN 'infected_indicator' THEN 'high'
			WHEN 'packet_sniffer' THEN 'high'
			WHEN 'warning' THEN 'medium'
			WHEN 'suspicious' THEN 'medium'
			WHEN 'vulnerable_disabled' THEN 'medium'
			ELSE 'info'
		END AS severity,
		CASE cf.kind
			WHEN 'not_tested' THEN 'incomplete'
			WHEN 'not_found' THEN 'incomplete'
			ELSE 'review_required'
		END AS status,
		cf.kind AS category,
		CASE WHEN cf.test_name <> '' THEN cf.test_name ELSE 'chkrootkit' END AS title,
		cf.message AS description,
		cf.test_name AS resource,
		CASE cf.kind
			WHEN 'not_tested' THEN 'Verificar os pré-requisitos do teste e repetir a varredura.'
			WHEN 'not_found' THEN 'Verificar os pré-requisitos do teste e repetir a varredura.'
			ELSE 'Revisar o sinal no contexto do host; isoladamente ele não confirma comprometimento.'
		END AS recommendation,
		cr.completed_at AS observed_at,
		'local_host' AS scope,
		'run:' || cr.id || '#' || cf.ordinal AS source_ref
	FROM chkrootkit_findings cf
	JOIN chkrootkit_scan_runs cr ON cr.id = cf.run_id;

	CREATE INDEX IF NOT EXISTS idx_fw_rules_chain    ON firewall_rules(chain);
	CREATE INDEX IF NOT EXISTS idx_fw_rules_priority ON firewall_rules(priority);
	CREATE INDEX IF NOT EXISTS idx_connection_logs_ts ON connection_logs(ts);
	CREATE INDEX IF NOT EXISTS idx_firewall_events_last_seen ON firewall_events(last_seen DESC);
	CREATE INDEX IF NOT EXISTS idx_firewall_events_remote ON firewall_events(remote_ip, last_seen DESC);
	-- idx_connection_logs_observed_at is created after the legacy connection_logs
	-- column migration below. Creating it here breaks upgrades from schemas that
	-- predate last_seen because CREATE TABLE IF NOT EXISTS does not add columns.
	CREATE INDEX IF NOT EXISTS idx_dashboard_metric_samples_ts
		ON dashboard_metric_samples(ts);
	CREATE INDEX IF NOT EXISTS idx_network_devices_last_seen ON network_devices(last_seen);
	CREATE INDEX IF NOT EXISTS idx_lynis_scan_runs_completed
		ON lynis_scan_runs(completed_at DESC, id DESC);
	CREATE INDEX IF NOT EXISTS idx_lynis_findings_run
		ON lynis_findings(run_id, ordinal);
	CREATE INDEX IF NOT EXISTS idx_lynis_report_entries_run
		ON lynis_report_entries(run_id, ordinal);
	CREATE INDEX IF NOT EXISTS idx_chkrootkit_scan_runs_completed
		ON chkrootkit_scan_runs(completed_at DESC, id DESC);
	CREATE INDEX IF NOT EXISTS idx_chkrootkit_findings_run
		ON chkrootkit_findings(run_id, ordinal);
	`)

	if err != nil {
		return err
	}

	lynisRunColumns := []string{
		`ALTER TABLE lynis_scan_runs ADD COLUMN error_code TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE lynis_scan_runs ADD COLUMN error_message TEXT NOT NULL DEFAULT ''`,
	}
	for _, statement := range lynisRunColumns {
		if _, alterErr := s.db.Exec(statement); alterErr != nil &&
			!strings.Contains(strings.ToLower(alterErr.Error()), "duplicate column") {
			return fmt.Errorf("migrate Lynis audit lifecycle: %w", alterErr)
		}
	}

	chkrootkitRunColumns := []string{
		`ALTER TABLE chkrootkit_scan_runs ADD COLUMN error_code TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE chkrootkit_scan_runs ADD COLUMN error_message TEXT NOT NULL DEFAULT ''`,
	}
	for _, statement := range chkrootkitRunColumns {
		if _, alterErr := s.db.Exec(statement); alterErr != nil &&
			!strings.Contains(strings.ToLower(alterErr.Error()), "duplicate column") {
			return fmt.Errorf("migrate chkrootkit scan lifecycle: %w", alterErr)
		}
	}

	interfaceProfileColumns := []string{
		`ALTER TABLE network_interface_profiles ADD COLUMN link_managed INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE network_interface_profiles ADD COLUMN admin_up INTEGER NOT NULL DEFAULT 1`,
		`ALTER TABLE network_interface_profiles ADD COLUMN mtu INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE network_interface_profiles ADD COLUMN address_mode TEXT NOT NULL DEFAULT 'system'`,
		`ALTER TABLE network_interface_profiles ADD COLUMN ipv4_json TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE network_interface_profiles ADD COLUMN ipv6_json TEXT NOT NULL DEFAULT '[]'`,
	}
	for _, statement := range interfaceProfileColumns {
		if _, alterErr := s.db.Exec(statement); alterErr != nil &&
			!strings.Contains(strings.ToLower(alterErr.Error()), "duplicate column") {
			return fmt.Errorf("migrate network interface profiles: %w", alterErr)
		}
	}

	vlanColumns := []string{
		`ALTER TABLE network_vlans ADD COLUMN ipv4_json TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE network_vlans ADD COLUMN ipv6_json TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE network_vlans ADD COLUMN admin_up INTEGER NOT NULL DEFAULT 1`,
	}
	for _, statement := range vlanColumns {
		if _, alterErr := s.db.Exec(statement); alterErr != nil &&
			!strings.Contains(strings.ToLower(alterErr.Error()), "duplicate column") {
			return fmt.Errorf("migrate managed VLANs: %w", alterErr)
		}
	}

	dhcpReservationColumns := []string{
		`ALTER TABLE dhcp_reservations ADD COLUMN scope_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE dhcp_reservations ADD COLUMN client_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE dhcp_reservations ADD COLUMN duid TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE dhcp_reservations ADD COLUMN ipv6 TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE dhcp_reservations ADD COLUMN device_type TEXT NOT NULL DEFAULT 'generic'`,
	}
	for _, statement := range dhcpReservationColumns {
		if _, alterErr := s.db.Exec(statement); alterErr != nil &&
			!strings.Contains(strings.ToLower(alterErr.Error()), "duplicate column") {
			return fmt.Errorf("migrate DHCP reservations: %w", alterErr)
		}
	}

	dashboardMetricColumns := []string{
		`ALTER TABLE dashboard_metric_samples ADD COLUMN traffic_available INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE dashboard_metric_samples ADD COLUMN rx_bytes INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE dashboard_metric_samples ADD COLUMN tx_bytes INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE dashboard_metric_samples ADD COLUMN lan_rx_mbps REAL NOT NULL DEFAULT 0`,
		`ALTER TABLE dashboard_metric_samples ADD COLUMN lan_tx_mbps REAL NOT NULL DEFAULT 0`,
		`ALTER TABLE dashboard_metric_samples ADD COLUMN lan_traffic_available INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE dashboard_metric_samples ADD COLUMN lan_rx_bytes INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE dashboard_metric_samples ADD COLUMN lan_tx_bytes INTEGER NOT NULL DEFAULT 0`,
		// Peak columns — track the highest rate seen across all 2-second polls
		// within the 30-second history window. Rows from before this migration
		// have 0, which the aggregation query treats as "no peak data available".
		`ALTER TABLE dashboard_metric_samples ADD COLUMN rx_mbps_peak REAL NOT NULL DEFAULT 0`,
		`ALTER TABLE dashboard_metric_samples ADD COLUMN tx_mbps_peak REAL NOT NULL DEFAULT 0`,
		`ALTER TABLE dashboard_metric_samples ADD COLUMN lan_rx_mbps_peak REAL NOT NULL DEFAULT 0`,
		`ALTER TABLE dashboard_metric_samples ADD COLUMN lan_tx_mbps_peak REAL NOT NULL DEFAULT 0`,
		`ALTER TABLE dashboard_metric_samples ADD COLUMN disk_read_mbps_peak REAL NOT NULL DEFAULT 0`,
		`ALTER TABLE dashboard_metric_samples ADD COLUMN disk_write_mbps_peak REAL NOT NULL DEFAULT 0`,
	}
	for _, statement := range dashboardMetricColumns {
		if _, alterErr := s.db.Exec(statement); alterErr != nil &&
			!strings.Contains(
				strings.ToLower(alterErr.Error()),
				"duplicate column",
			) {
			return fmt.Errorf(
				"migrate dashboard metric samples: %w",
				alterErr,
			)
		}
	}

	// Existing installations created before system_match need the column and
	// must classify the three built-in rules before the next firewall apply.
	if _, alterErr := s.db.Exec(`ALTER TABLE firewall_rules ADD COLUMN system_match TEXT NOT NULL DEFAULT ''`); alterErr != nil && !strings.Contains(strings.ToLower(alterErr.Error()), "duplicate column") {
		return fmt.Errorf("add firewall_rules.system_match: %w", alterErr)
	}
	// Preserve the IPv4 behavior of existing operator rules. The built-in
	// built-in management and structural rules are promoted to dual stack below.
	if _, alterErr := s.db.Exec(`ALTER TABLE firewall_rules ADD COLUMN family TEXT NOT NULL DEFAULT 'ipv4' CHECK(family IN ('any','ipv4','ipv6'))`); alterErr != nil && !strings.Contains(strings.ToLower(alterErr.Error()), "duplicate column") {
		return fmt.Errorf("add firewall_rules.family: %w", alterErr)
	}
	if _, err := s.db.Exec(`
		UPDATE firewall_rules SET system_match='loopback' WHERE id='def-lo' AND system_match='';
		UPDATE firewall_rules SET system_match='established_related' WHERE id IN ('def-est','def-fwd-est') AND system_match='';
		UPDATE firewall_rules
		SET family='any'
		WHERE id IN ('def-lo','def-est','def-icmp','def-ssh','def-web','def-dns','def-fwd-est');

		-- Restrict only the recognizable built-in Manager rule to the configured
		-- management interface. Any operator source/port customization is preserved.
		UPDATE firewall_rules
		SET system_match='management_interface',
		    name='Acesso ao painel web',
		    description='Regra inicial do Manager/API, limitada à interface de gerenciamento selecionada na instalação. Controla o firewall; não altera a porta HTTPS em que o Manager escuta.',
		    updated_at=datetime('now')
		WHERE id='def-web'
		  AND created_by='system'
		  AND chain='input'
		  AND protocol='tcp'
		  AND action='pass'
		  AND COALESCE(src_addr,'any')='any'
		  AND COALESCE(dst_addr,'any')='any'
		  AND COALESCE(system_match,'')=''
		  AND REPLACE(COALESCE(dst_port,''),' ','') IN ('1699','8080','80,8080','8080,80')
		  AND name IN ('Anti-Lockout: Painel Web','Acesso ao painel web');
		UPDATE firewall_rules SET family='ipv4' WHERE id='def-dhcp';

		-- Management-port migration: move only recognizable SECENTRAL web-rule
		-- defaults to 1699. Operator-customized policies (for example 443,80)
		-- are deliberately preserved.
		UPDATE firewall_rules
		SET dst_port='1699', updated_at=datetime('now')
		WHERE id='def-web'
		  AND created_by='system'
		  AND chain='input'
		  AND protocol='tcp'
		  AND action='pass'
		  AND REPLACE(COALESCE(dst_port,''),' ','') IN ('8080','80,8080','8080,80')
		  AND name IN ('Anti-Lockout: Painel Web','Acesso ao painel web');

		-- Phase 6 follow-up: these rules are ordinary operator-controlled policy,
		-- not immutable anti-lockout rules. Update only the legacy labels; all
		-- other operator-selected policy fields are deliberately preserved.
		UPDATE firewall_rules
		SET name='Acesso administrativo SSH',
		    description='Regra inicial de entrada para SSH. Controla o firewall; não altera a porta em que o serviço SSH escuta.'
		WHERE id='def-ssh'
		  AND name='Anti-Lockout: SSH'
		  AND description IN ('Acesso administrativo via terminal','Sistema');
		UPDATE firewall_rules
		SET name='Acesso ao painel web',
		    description='Regra inicial de entrada para o Manager/API. Controla o firewall; não altera a porta HTTPS em que o Manager escuta.'
		WHERE id='def-web'
		  AND name='Anti-Lockout: Painel Web'
		  AND description IN ('Acesso à API Secentral','Sistema');
	`); err != nil {
		return fmt.Errorf("classify built-in firewall rules: %w", err)
	}

	// Quick block rules created by older dashboard versions used the default
	// priority and could be evaluated after state-accept rules on input/forward.
	// Move only rules whose description identifies the Connections shortcut.
	if _, err := s.db.Exec(`
		UPDATE firewall_rules
		SET priority=-1000
		WHERE priority >= 0
		  AND action IN ('drop','reject')
		  AND (description LIKE 'Criada a partir da tela de Conexões%'
		       OR description LIKE 'Bloqueio rápido criado pela tela de Conexões%');
	`); err != nil {
		return fmt.Errorf("prioritize legacy connection block rules: %w", err)
	}

	connectionLogColumns := []string{
		`ALTER TABLE connection_logs ADD COLUMN first_seen TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE connection_logs ADD COLUMN last_seen TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE connection_logs ADD COLUMN mode TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE connection_logs ADD COLUMN direction TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE connection_logs ADD COLUMN client_ip TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE connection_logs ADD COLUMN client_port TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE connection_logs ADD COLUMN remote_ip TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE connection_logs ADD COLUMN remote_port TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE connection_logs ADD COLUMN service_port TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE connection_logs ADD COLUMN domain TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE connection_logs ADD COLUMN remote_host TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE connection_logs ADD COLUMN remote_host_source TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE connection_logs ADD COLUMN remote_host_confidence TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE connection_logs ADD COLUMN remote_host_observed_at TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE connection_logs ADD COLUMN local_host TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE connection_logs ADD COLUMN dns_aliases TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE connection_logs ADD COLUMN dns_query_type TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE connection_logs ADD COLUMN dns_source TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE connection_logs ADD COLUMN dns_confidence TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE connection_logs ADD COLUMN dns_observed_at TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE connection_logs ADD COLUMN service TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE connection_logs ADD COLUMN process_pid INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE connection_logs ADD COLUMN process_uid INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE connection_logs ADD COLUMN process_name TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE connection_logs ADD COLUMN process_user TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE connection_logs ADD COLUMN nat INTEGER NOT NULL DEFAULT 0`,
	}
	for _, statement := range connectionLogColumns {
		if _, alterErr := s.db.Exec(statement); alterErr != nil && !strings.Contains(strings.ToLower(alterErr.Error()), "duplicate column") {
			return fmt.Errorf("migrate connection_logs: %w", alterErr)
		}
	}
	if _, err := s.db.Exec(`
		CREATE INDEX IF NOT EXISTS idx_connection_logs_observed_at
		ON connection_logs(COALESCE(NULLIF(last_seen, ''), ts));
	`); err != nil {
		return fmt.Errorf("index connection timeline: %w", err)
	}
	// Blocklist migration failures affect policy integrity and must not be
	// silently ignored. Only the expected idempotent duplicate-column response
	// is acceptable on an already migrated database.
	blocklistColumns := []string{
		`ALTER TABLE blocklists ADD COLUMN status TEXT NOT NULL DEFAULT 'idle'`,
		`ALTER TABLE blocklists ADD COLUMN last_known_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE blocklists ADD COLUMN last_error TEXT DEFAULT NULL`,
		`ALTER TABLE blocklists ADD COLUMN last_attempted_at TEXT DEFAULT NULL`,
		`ALTER TABLE blocklists ADD COLUMN last_succeeded_at TEXT DEFAULT NULL`,
	}
	for _, statement := range blocklistColumns {
		if _, alterErr := s.db.Exec(statement); alterErr != nil && !strings.Contains(strings.ToLower(alterErr.Error()), "duplicate column") {
			return fmt.Errorf("migrate blocklist state columns: %w", alterErr)
		}
	}
	// Users table migrations are security-sensitive. Ignore only the expected
	// duplicate-column response; any other migration failure must abort startup.
	userColumns := []string{
		`ALTER TABLE users ADD COLUMN email TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'active'`,
		`ALTER TABLE users ADD COLUMN last_ip TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN auth_version INTEGER NOT NULL DEFAULT 1`,
		`ALTER TABLE users ADD COLUMN password_changed_at TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN failed_login_attempts INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE users ADD COLUMN locked_until TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0`,
	}
	for _, statement := range userColumns {
		if _, alterErr := s.db.Exec(statement); alterErr != nil && !strings.Contains(strings.ToLower(alterErr.Error()), "duplicate column") {
			return fmt.Errorf("migrate users security columns: %w", alterErr)
		}
	}
	if err := s.migrateAuthRefreshActivity(); err != nil {
		return err
	}
	if _, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS settings_audit (
			id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,
			actor_id TEXT NOT NULL DEFAULT '', actor_username TEXT NOT NULL DEFAULT '',
			action TEXT NOT NULL, target_type TEXT NOT NULL DEFAULT '',
			target_id TEXT NOT NULL DEFAULT '', client_ip TEXT NOT NULL DEFAULT '',
			request_id TEXT NOT NULL DEFAULT '', outcome TEXT NOT NULL DEFAULT 'success',
			previous_hash TEXT NOT NULL DEFAULT '', event_hash TEXT NOT NULL DEFAULT '',
			details TEXT NOT NULL DEFAULT '{}'
		) STRICT;
		CREATE INDEX IF NOT EXISTS idx_settings_audit_ts ON settings_audit(ts DESC);
	`); err != nil {
		return fmt.Errorf("migrate settings audit: %w", err)
	}
	auditColumns := []string{
		`ALTER TABLE settings_audit ADD COLUMN request_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE settings_audit ADD COLUMN outcome TEXT NOT NULL DEFAULT 'success'`,
		`ALTER TABLE settings_audit ADD COLUMN previous_hash TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE settings_audit ADD COLUMN event_hash TEXT NOT NULL DEFAULT ''`,
	}
	for _, statement := range auditColumns {
		if _, alterErr := s.db.Exec(statement); alterErr != nil && !strings.Contains(strings.ToLower(alterErr.Error()), "duplicate column") {
			return fmt.Errorf("migrate audit integrity columns: %w", alterErr)
		}
	}
	if _, err := s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_settings_audit_request_id ON settings_audit(request_id)`); err != nil {
		return fmt.Errorf("migrate audit request index: %w", err)
	}

	return nil
}

// Connection-log and dashboard-metric persistence and aggregation.
package store

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/secentral/secentral/internal/api"
)

// ── Connection Logs ────────────────────────────────────────────────

func (s *DB) InsertConnectionLog(l api.ConnectionLog) error {
	aliases, err := json.Marshal(l.DNSAliases)
	if err != nil {
		return fmt.Errorf("encode DNS aliases: %w", err)
	}
	query := `INSERT INTO connection_logs
		(ts, first_seen, last_seen, mode, direction, protocol,
		 src, src_port, dst, dst_port, client_ip, client_port, remote_ip, remote_port, service_port,
		 dst_host, domain, remote_host, remote_host_source, remote_host_confidence, remote_host_observed_at, local_host,
		 dns_aliases, dns_query_type, dns_source, dns_confidence, dns_observed_at, service,
		 process_pid, process_uid, process_name, process_user, state, ttl,
		 bytes_up, bytes_dn, nat)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err = s.db.Exec(query,
		l.TS, l.FirstSeen, l.LastSeen, l.Mode, l.Direction, l.Protocol,
		l.Src, l.SrcPort, l.Dst, l.DstPort, l.ClientIP, l.ClientPort, l.RemoteIP, l.RemotePort, l.ServicePort,
		l.DstHost, l.Domain, l.RemoteHost, l.RemoteHostSource, l.RemoteHostConfidence, l.RemoteHostObservedAt, l.LocalHost,
		string(aliases), l.DNSQueryType, l.DNSSource, l.DNSConfidence, l.DNSObservedAt, l.Service,
		l.ProcessPID, l.ProcessUID, l.ProcessName, l.ProcessUser, l.State, l.TTL,
		l.BytesUp, l.BytesDn, boolToInt(l.NAT),
	)
	return err
}

func (s *DB) ListConnectionLogs(filter api.ConnectionLogFilter) ([]api.ConnectionLog, error) {
	if filter.Since.IsZero() {
		filter.Since = time.Now().UTC().Add(-15 * time.Minute)
	}
	if filter.Until.IsZero() {
		filter.Until = time.Now().UTC()
	}
	if filter.Limit <= 0 || filter.Limit > 10000 {
		filter.Limit = 5000
	}
	order := "DESC"
	if strings.EqualFold(filter.Order, "oldest") {
		order = "ASC"
	}
	query := `SELECT id, ts, first_seen, last_seen, mode, direction, protocol,
		 src, src_port, dst, dst_port, client_ip, client_port, remote_ip, remote_port, service_port,
		 dst_host, domain, remote_host, remote_host_source, remote_host_confidence, remote_host_observed_at, local_host,
		 dns_aliases, dns_query_type, dns_source, dns_confidence, dns_observed_at, service,
		 process_pid, process_uid, process_name, process_user, state, ttl,
		 bytes_up, bytes_dn, nat
		FROM connection_logs
		WHERE COALESCE(NULLIF(last_seen, ''), ts) >= ?
		  AND COALESCE(NULLIF(last_seen, ''), ts) <= ?
		ORDER BY COALESCE(NULLIF(last_seen, ''), ts) ` + order + `, id ` + order + ` LIMIT ?`
	rows, err := s.db.Query(query, filter.Since.UTC().Format(time.RFC3339), filter.Until.UTC().Format(time.RFC3339), filter.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []api.ConnectionLog
	for rows.Next() {
		var l api.ConnectionLog
		var nat int
		var aliases string
		if err := rows.Scan(
			&l.ID, &l.TS, &l.FirstSeen, &l.LastSeen, &l.Mode, &l.Direction, &l.Protocol,
			&l.Src, &l.SrcPort, &l.Dst, &l.DstPort, &l.ClientIP, &l.ClientPort, &l.RemoteIP, &l.RemotePort, &l.ServicePort,
			&l.DstHost, &l.Domain, &l.RemoteHost, &l.RemoteHostSource, &l.RemoteHostConfidence, &l.RemoteHostObservedAt, &l.LocalHost,
			&aliases, &l.DNSQueryType, &l.DNSSource, &l.DNSConfidence, &l.DNSObservedAt, &l.Service,
			&l.ProcessPID, &l.ProcessUID, &l.ProcessName, &l.ProcessUser, &l.State, &l.TTL,
			&l.BytesUp, &l.BytesDn, &nat,
		); err != nil {
			return nil, err
		}
		if aliases != "" {
			if err := json.Unmarshal([]byte(aliases), &l.DNSAliases); err != nil {
				return nil, fmt.Errorf("decode DNS aliases for connection log %d: %w", l.ID, err)
			}
		}
		l.NAT = nat == 1
		list = append(list, l)
	}
	return list, rows.Err()
}

func connectionContainsPattern(value string) string {
	replacer := strings.NewReplacer(
		`\`, `\\`,
		`%`, `\%`,
		`_`, `\_`,
	)
	return "%" + replacer.Replace(strings.ToLower(strings.TrimSpace(value))) + "%"
}

func connectionHostIdentitySourceSQL(column string) string {
	return `LOWER(TRIM(COALESCE(` + column + `, ''))) IN (` +
		`'ptr','manual','dhcp','dhcp-reservation','reservation','network-device','hosts','mdns','llmnr','netbios')`
}

func connectionStoredDomainSQL() string {
	return `CASE
		WHEN TRIM(COALESCE(domain, '')) <> ''
			THEN LOWER(RTRIM(TRIM(domain), '.'))
		WHEN TRIM(COALESCE(remote_host, '')) <> '' THEN ''
		WHEN ` + connectionHostIdentitySourceSQL("dns_source") + ` THEN ''
		ELSE LOWER(RTRIM(TRIM(COALESCE(dst_host, '')), '.'))
	END`
}

func localConnectionAddressSQL(column string) string {
	return `(LOWER(COALESCE(` + column + `, '')) = '::1'
		OR LOWER(COALESCE(` + column + `, '')) = '0:0:0:0:0:0:0:1'
		OR LOWER(COALESCE(` + column + `, '')) = '0000:0000:0000:0000:0000:0000:0000:0001'
		OR LOWER(COALESCE(` + column + `, '')) LIKE '127.%'
		OR LOWER(COALESCE(` + column + `, '')) LIKE '::ffff:127.%')`
}

func normalizeConnectionAggregationFilter(
	filter api.ConnectionTimelineFilter,
) api.ConnectionTimelineFilter {
	if filter.Since.IsZero() {
		filter.Since = time.Now().UTC().Add(-15 * time.Minute)
	}
	if filter.Until.IsZero() {
		filter.Until = time.Now().UTC()
	}
	return filter
}

func connectionAggregationWhere(
	filter api.ConnectionTimelineFilter,
) (string, []any) {
	timestampSQL := `COALESCE(NULLIF(last_seen, ''), ts)`
	where := []string{
		timestampSQL + ` >= ?`,
		timestampSQL + ` <= ?`,
	}
	whereArgs := []any{
		filter.Since.UTC().Format(time.RFC3339),
		filter.Until.UTC().Format(time.RFC3339),
	}

	if value := strings.ToLower(strings.TrimSpace(filter.Protocol)); value != "" {
		where = append(where, `LOWER(protocol) = ?`)
		whereArgs = append(whereArgs, value)
	}
	if value := strings.TrimSpace(filter.Direction); value != "" {
		where = append(where, `LOWER(direction) LIKE ? ESCAPE '\'`)
		whereArgs = append(whereArgs, connectionContainsPattern(value))
	}
	if value := strings.ToUpper(strings.TrimSpace(filter.State)); value != "" {
		where = append(where, `UPPER(state) = ?`)
		whereArgs = append(whereArgs, value)
	}
	if value := strings.TrimSpace(filter.Client); value != "" {
		where = append(where, `LOWER(COALESCE(
			NULLIF(client_ip, ''),
			CASE
				WHEN INSTR(LOWER(COALESCE(direction, '')), 'inbound') > 0
					THEN dst
				ELSE src
			END,
			''
		)) LIKE ? ESCAPE '\'`)
		whereArgs = append(whereArgs, connectionContainsPattern(value))
	}
	if value := strings.TrimSpace(filter.RemotePort); value != "" {
		where = append(where, `service_port = ?`)
		whereArgs = append(whereArgs, value)
	}
	if filter.DomainOnly {
		where = append(where, `(`+connectionStoredDomainSQL()+`) <> ''`)
	}
	if !filter.IncludeLocal {
		localAddresses := make([]string, 0, 4)
		for _, column := range []string{
			"client_ip", "remote_ip", "src", "dst",
		} {
			localAddresses = append(
				localAddresses,
				localConnectionAddressSQL(column),
			)
		}
		where = append(where,
			`LOWER(COALESCE(direction, '')) <> 'local'`,
			`LOWER(RTRIM(COALESCE(NULLIF(domain, ''), NULLIF(dst_host, ''), ''), '.')) <> 'localhost'`,
			`LOWER(RTRIM(COALESCE(NULLIF(domain, ''), NULLIF(dst_host, ''), ''), '.')) NOT LIKE '%.localhost'`,
			`NOT (`+strings.Join(localAddresses, " OR ")+`)`,
		)
	}
	if value := strings.TrimSpace(filter.Search); value != "" {
		pattern := connectionContainsPattern(value)
		columns := []string{
			"protocol", "direction", "client_ip", "client_port",
			"remote_ip", "remote_port", "service_port", "dst_host",
			"domain", "remote_host", "local_host", "dns_aliases",
			"service", "process_name", "process_user", "state", "src", "dst",
			"src_port", "dst_port",
		}
		conditions := make([]string, 0, len(columns))
		for _, column := range columns {
			conditions = append(
				conditions,
				`LOWER(COALESCE(`+column+`, '')) LIKE ? ESCAPE '\'`,
			)
			whereArgs = append(whereArgs, pattern)
		}
		where = append(where, `(`+strings.Join(conditions, " OR ")+`)`)
	}

	return strings.Join(where, " AND "), whereArgs
}

// AggregateConnectionTimeline summarizes every matching historical row in
// SQLite. It deliberately does not use the table's 10,000-row presentation
// limit, so a seven-day chart describes the complete retained period.
func (s *DB) AggregateConnectionTimeline(
	filter api.ConnectionTimelineFilter,
) ([]api.ConnectionTimelinePoint, error) {
	filter = normalizeConnectionAggregationFilter(filter)
	if filter.BucketCount < 1 {
		filter.BucketCount = 60
	}
	if filter.BucketSeconds < 1 {
		filter.BucketSeconds = 1
	}

	timestampSQL := `COALESCE(NULLIF(last_seen, ''), ts)`
	whereSQL, whereArgs := connectionAggregationWhere(filter)

	query := `WITH filtered AS (
		SELECT
			MAX(0, MIN(?, CAST(
				(unixepoch(` + timestampSQL + `) - unixepoch(?)) / ?
				AS INTEGER
			))) AS bucket_index,
			LOWER(COALESCE(protocol, '')) AS protocol,
			LOWER(COALESCE(direction, '')) AS direction,
			UPPER(COALESCE(state, '')) AS state,
			CASE
				WHEN LOWER(COALESCE(protocol, '')) IN ('icmp', 'icmpv6')
					THEN 'icmp'
				WHEN LOWER(COALESCE(protocol, '')) = 'udp'
					AND TRIM(COALESCE(service_port, '')) = '443'
					THEN 'quic'
				WHEN LOWER(COALESCE(protocol, '')) = 'tcp'
					AND TRIM(COALESCE(service_port, '')) IN ('443', '8443')
					THEN 'https'
				WHEN LOWER(COALESCE(protocol, '')) = 'tcp'
					AND TRIM(COALESCE(service_port, '')) IN ('80', '8080')
					THEN 'http'
				WHEN (
					LOWER(COALESCE(protocol, '')) IN ('tcp', 'udp')
					AND TRIM(COALESCE(service_port, '')) = '53'
				) OR (
					LOWER(COALESCE(protocol, '')) = 'tcp'
					AND TRIM(COALESCE(service_port, '')) = '853'
				) THEN 'dns'
				WHEN LOWER(COALESCE(protocol, '')) = 'tcp'
					AND TRIM(COALESCE(service_port, '')) = '22'
					THEN 'ssh'
				WHEN LOWER(COALESCE(protocol, '')) = 'udp'
					AND TRIM(COALESCE(service_port, '')) = '123'
					THEN 'ntp'
				ELSE 'other'
			END AS service_group
		FROM connection_logs
		WHERE ` + whereSQL + `
	)
	SELECT
		bucket_index,
		COUNT(*),
		SUM(CASE WHEN protocol = 'tcp' THEN 1 ELSE 0 END),
		SUM(CASE WHEN protocol = 'udp' THEN 1 ELSE 0 END),
		SUM(CASE WHEN protocol IN ('icmp', 'icmpv6') THEN 1 ELSE 0 END),
		SUM(CASE WHEN protocol NOT IN ('tcp', 'udp', 'icmp', 'icmpv6')
			THEN 1 ELSE 0 END),
		SUM(CASE WHEN INSTR(direction, 'inbound') > 0 THEN 1 ELSE 0 END),
		SUM(CASE WHEN INSTR(direction, 'outbound') > 0 THEN 1 ELSE 0 END),
		SUM(CASE WHEN INSTR(direction, 'inbound') = 0
			AND INSTR(direction, 'outbound') = 0 THEN 1 ELSE 0 END),
		SUM(CASE WHEN service_group = 'https' THEN 1 ELSE 0 END),
		SUM(CASE WHEN service_group = 'http' THEN 1 ELSE 0 END),
		SUM(CASE WHEN service_group = 'dns' THEN 1 ELSE 0 END),
		SUM(CASE WHEN service_group = 'ssh' THEN 1 ELSE 0 END),
		SUM(CASE WHEN service_group = 'ntp' THEN 1 ELSE 0 END),
		SUM(CASE WHEN service_group = 'quic' THEN 1 ELSE 0 END),
		SUM(CASE WHEN service_group = 'icmp' THEN 1 ELSE 0 END),
		SUM(CASE WHEN service_group = 'other' THEN 1 ELSE 0 END),
		SUM(CASE WHEN protocol = 'tcp' AND state = 'ESTABLISHED' THEN 1 ELSE 0 END),
		SUM(CASE WHEN protocol = 'tcp' AND state = 'SYN_SENT' THEN 1 ELSE 0 END),
		SUM(CASE WHEN protocol = 'tcp' AND state = 'SYN_RECV' THEN 1 ELSE 0 END),
		SUM(CASE WHEN protocol = 'tcp' AND state = 'TIME_WAIT' THEN 1 ELSE 0 END),
		SUM(CASE WHEN protocol = 'tcp' AND state = 'CLOSE_WAIT' THEN 1 ELSE 0 END),
		SUM(CASE WHEN protocol = 'tcp'
			AND state NOT IN (
				'ESTABLISHED', 'SYN_SENT', 'SYN_RECV', 'TIME_WAIT', 'CLOSE_WAIT'
			) THEN 1 ELSE 0 END)
	FROM filtered
	GROUP BY bucket_index
	ORDER BY bucket_index ASC`

	args := []any{
		filter.BucketCount - 1,
		filter.Since.UTC().Format(time.RFC3339),
		filter.BucketSeconds,
	}
	args = append(args, whereArgs...)
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	points := make([]api.ConnectionTimelinePoint, 0, filter.BucketCount)
	for rows.Next() {
		var point api.ConnectionTimelinePoint
		if err := rows.Scan(
			&point.BucketIndex,
			&point.Total,
			&point.TCP,
			&point.UDP,
			&point.ICMP,
			&point.OtherProtocol,
			&point.Inbound,
			&point.Outbound,
			&point.OtherDirection,
			&point.ServiceHTTPS,
			&point.ServiceHTTP,
			&point.ServiceDNS,
			&point.ServiceSSH,
			&point.ServiceNTP,
			&point.ServiceQUIC,
			&point.ServiceICMP,
			&point.ServiceOther,
			&point.Established,
			&point.SYNSent,
			&point.SYNRecv,
			&point.TimeWait,
			&point.CloseWait,
			&point.OtherTCPState,
		); err != nil {
			return nil, err
		}
		points = append(points, point)
	}
	return points, rows.Err()
}

// AggregateTopConnections ranks destinations over the complete filtered
// period. A DNS name is preferred as the grouping key; connections without a
// correlated name fall back to the normalized remote IP.
func (s *DB) AggregateTopConnections(
	filter api.ConnectionTimelineFilter,
	limit int,
) ([]api.ConnectionTopItem, error) {
	filter = normalizeConnectionAggregationFilter(filter)
	if limit < 1 {
		limit = 25
	}
	if limit > 100 {
		limit = 100
	}
	whereSQL, whereArgs := connectionAggregationWhere(filter)

	query := `WITH filtered AS (
		SELECT
			` + connectionStoredDomainSQL() + ` AS domain,
			COALESCE(
				NULLIF(remote_ip, ''),
				CASE
					WHEN INSTR(LOWER(COALESCE(direction, '')), 'inbound') > 0
						THEN src
					ELSE dst
				END,
				''
			) AS remote_ip,
			COALESCE(service, '') AS service,
			COALESCE(bytes_up, 0) + COALESCE(bytes_dn, 0) AS bytes
		FROM connection_logs
		WHERE ` + whereSQL + `
	),
	targets AS (
		SELECT
			CASE
				WHEN domain <> '' THEN 'domain:' || domain
				WHEN remote_ip <> '' THEN 'ip:' || LOWER(remote_ip)
				ELSE ''
			END AS target_key,
			domain,
			remote_ip,
			service,
			bytes
		FROM filtered
	)
	SELECT
		-- Decode the canonical value from target_key to ensure determinism.
		-- MAX(domain) / MAX(remote_ip) would pick arbitrarily among rows.
		CASE WHEN SUBSTR(target_key, 1, 7) = 'domain:' THEN SUBSTR(target_key, 8) ELSE '' END,
		CASE WHEN SUBSTR(target_key, 1, 3) = 'ip:' THEN SUBSTR(target_key, 4)
		     WHEN SUBSTR(target_key, 1, 7) = 'domain:' THEN MAX(remote_ip)
		     ELSE '' END,
		MAX(service),
		COUNT(*),
		SUM(bytes)
	FROM targets
	WHERE target_key <> ''
	GROUP BY target_key
	ORDER BY COUNT(*) DESC, SUM(bytes) DESC, target_key ASC
	LIMIT ?`

	args := append(whereArgs, limit)
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]api.ConnectionTopItem, 0, limit)
	for rows.Next() {
		var item api.ConnectionTopItem
		if err := rows.Scan(
			&item.Domain,
			&item.RemoteIP,
			&item.Service,
			&item.Count,
			&item.Bytes,
		); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *DB) DeleteOldConnectionLogs(retentionDays int) error {
	if retentionDays < 1 {
		retentionDays = 90
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -retentionDays).Format(time.RFC3339)
	_, err := s.db.Exec(`DELETE FROM connection_logs WHERE ts < ?`, cutoff)
	return err
}

// ── Dashboard Metric History ─────────────────────────────────────

func (s *DB) InsertDashboardMetricSample(
	sample api.DashboardMetricSample,
) error {
	_, err := s.db.Exec(`
		INSERT INTO dashboard_metric_samples (
			ts, cpu_percent, memory_percent, disk_percent,
			rx_mbps, tx_mbps, lan_rx_mbps, lan_tx_mbps,
			traffic_available, rx_bytes, tx_bytes,
			lan_traffic_available, lan_rx_bytes, lan_tx_bytes,
			disk_read_mbps, disk_write_mbps,
			conntrack_total, dns_available, dns_blocked_total,
			dns_allowed_total, dns_blocked, dns_allowed,
			rx_mbps_peak, tx_mbps_peak,
			lan_rx_mbps_peak, lan_tx_mbps_peak,
			disk_read_mbps_peak, disk_write_mbps_peak
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, sample.Timestamp.UTC().UnixMilli(),
		sample.CPUPercent, sample.MemoryPercent, sample.DiskPercent,
		sample.RXMbps, sample.TXMbps, sample.LANRXMbps, sample.LANTXMbps,
		boolToInt(sample.TrafficAvailable),
		sample.RXBytes, sample.TXBytes,
		boolToInt(sample.LANTrafficAvailable), sample.LANRXBytes,
		sample.LANTXBytes,
		sample.DiskReadMbps, sample.DiskWriteMbps, sample.ConntrackTotal,
		boolToInt(sample.DNSAvailable), sample.DNSBlockedTotal,
		sample.DNSAllowedTotal, sample.DNSBlocked, sample.DNSAllowed,
		sample.RXMbpsPeak, sample.TXMbpsPeak,
		sample.LANRXMbpsPeak, sample.LANTXMbpsPeak,
		sample.DiskReadMbpsPeak, sample.DiskWriteMbpsPeak,
	)
	return err
}

func (s *DB) AggregateDashboardTimeline(
	filter api.DashboardTimelineFilter,
) ([]api.DashboardTimelinePoint, error) {
	if filter.Since.IsZero() {
		filter.Since = time.Now().UTC().Add(-15 * time.Minute)
	}
	if filter.Until.IsZero() {
		filter.Until = time.Now().UTC()
	}
	if filter.BucketCount < 1 {
		filter.BucketCount = 60
	}
	if filter.BucketSeconds < 1 {
		filter.BucketSeconds = 1
	}

	rows, err := s.db.Query(`
		WITH filtered AS (
			SELECT
				MAX(0, MIN(?, CAST(
					(ts - ?) / (1000 * ?)
					AS INTEGER
				))) AS bucket_index,
				cpu_percent, memory_percent, disk_percent,
				rx_mbps, tx_mbps, lan_rx_mbps, lan_tx_mbps,
				traffic_available, rx_bytes, tx_bytes,
				lan_traffic_available, lan_rx_bytes, lan_tx_bytes,
				disk_read_mbps, disk_write_mbps,
				conntrack_total, dns_available, dns_blocked, dns_allowed,
				rx_mbps_peak, tx_mbps_peak,
				lan_rx_mbps_peak, lan_tx_mbps_peak,
				disk_read_mbps_peak, disk_write_mbps_peak
			FROM dashboard_metric_samples
			WHERE ts >= ? AND ts <= ?
		)
		SELECT
			bucket_index,
			COUNT(*),
			AVG(cpu_percent),
			AVG(memory_percent),
			AVG(disk_percent),
			-- For rate columns: prefer MAX(peak) which captures true instantaneous
			-- spikes recorded by the 2-second accumulator. Fall back to MAX of the
			-- 30-second snapshot rate for rows that predate the peak columns
			-- (those have rx_mbps_peak = 0, treated as NULL by NULLIF).
			COALESCE(MAX(NULLIF(rx_mbps_peak, 0)),   MAX(rx_mbps)),
			COALESCE(MAX(NULLIF(tx_mbps_peak, 0)),   MAX(tx_mbps)),
			COALESCE(MAX(NULLIF(lan_rx_mbps_peak,0)),MAX(lan_rx_mbps)),
			COALESCE(MAX(NULLIF(lan_tx_mbps_peak,0)),MAX(lan_tx_mbps)),
			SUM(traffic_available),
			SUM(rx_bytes),
			SUM(tx_bytes),
			SUM(lan_traffic_available),
			SUM(lan_rx_bytes),
			SUM(lan_tx_bytes),
			COALESCE(MAX(NULLIF(disk_read_mbps_peak, 0)), MAX(disk_read_mbps)),
			COALESCE(MAX(NULLIF(disk_write_mbps_peak,0)), MAX(disk_write_mbps)),
			AVG(conntrack_total),
			SUM(dns_available),
			SUM(dns_blocked),
			SUM(dns_allowed),
			-- Raw peak columns exposed separately so the frontend can distinguish
			-- "peak within 30s window" from the bucket-level MAX above.
			MAX(rx_mbps_peak),
			MAX(tx_mbps_peak),
			MAX(lan_rx_mbps_peak),
			MAX(lan_tx_mbps_peak),
			MAX(disk_read_mbps_peak),
			MAX(disk_write_mbps_peak)
		FROM filtered
		GROUP BY bucket_index
		ORDER BY bucket_index ASC
	`,
		filter.BucketCount-1,
		filter.Since.UTC().UnixMilli(),
		filter.BucketSeconds,
		filter.Since.UTC().UnixMilli(),
		filter.Until.UTC().UnixMilli(),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	points := make(
		[]api.DashboardTimelinePoint,
		0,
		filter.BucketCount,
	)
	for rows.Next() {
		var point api.DashboardTimelinePoint
		if err := rows.Scan(
			&point.BucketIndex,
			&point.Samples,
			&point.CPUPercent,
			&point.MemoryPercent,
			&point.DiskPercent,
			&point.RXMbps,
			&point.TXMbps,
			&point.LANRXMbps,
			&point.LANTXMbps,
			&point.TrafficAvailable,
			&point.RXBytes,
			&point.TXBytes,
			&point.LANTrafficAvailable,
			&point.LANRXBytes,
			&point.LANTXBytes,
			&point.DiskReadMbps,
			&point.DiskWriteMbps,
			&point.ConntrackTotal,
			&point.DNSAvailable,
			&point.DNSBlocked,
			&point.DNSAllowed,
			&point.RXMbpsPeak,
			&point.TXMbpsPeak,
			&point.LANRXMbpsPeak,
			&point.LANTXMbpsPeak,
			&point.DiskReadMbpsPeak,
			&point.DiskWriteMbpsPeak,
		); err != nil {
			return nil, err
		}
		points = append(points, point)
	}
	return points, rows.Err()
}

func (s *DB) DeleteOldDashboardMetricSamples(
	retentionDays int,
) error {
	if retentionDays < 1 {
		retentionDays = 90
	}
	_, err := s.db.Exec(`
		DELETE FROM dashboard_metric_samples
		WHERE ts < unixepoch('now', '-' || ? || ' days') * 1000
	`, retentionDays)
	return err
}

func boolToInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

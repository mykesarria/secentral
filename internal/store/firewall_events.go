package store

import (
	"strings"
	"time"

	"github.com/secentral/secentral/internal/api"
	"github.com/secentral/secentral/internal/model"
)

func (s *DB) UpsertFirewallEvent(event model.FirewallEvent) error {
	_, err := s.db.Exec(`
		INSERT INTO firewall_events (
			id, sequence, first_seen, last_seen, mode, direction, family, protocol,
			src, src_port, dst, dst_port, client_ip, client_port, remote_ip, remote_port, service_port,
			input_interface, output_interface, chain, action, rule_id, rule_name, reason, kind, label,
			tcp_flags, icmp_type, icmp_code, event_count, bytes
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			last_seen=excluded.last_seen,
			rule_name=CASE WHEN excluded.rule_name <> '' THEN excluded.rule_name ELSE firewall_events.rule_name END,
			label=excluded.label,
			event_count=excluded.event_count,
			bytes=excluded.bytes`,
		event.ID, int64(event.Sequence), event.FirstSeen.UTC().Format(time.RFC3339Nano), event.LastSeen.UTC().Format(time.RFC3339Nano),
		string(event.Mode), event.Direction, event.Family, event.Protocol,
		event.Src, event.SrcPort, event.Dst, event.DstPort,
		event.ClientIP, event.ClientPort, event.RemoteIP, event.RemotePort, event.ServicePort,
		event.InputInterface, event.OutputInterface, event.Chain, event.Action,
		event.RuleID, event.RuleName, event.Reason, event.Kind, event.Label,
		event.TCPFlags, event.ICMPType, event.ICMPCode, int64(event.Count), int64(event.Bytes),
	)
	return err
}

func (s *DB) ListFirewallEvents(filter api.ConnectionLogFilter) ([]model.FirewallEvent, error) {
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
	rows, err := s.db.Query(`
		SELECT id, sequence, first_seen, last_seen, mode, direction, family, protocol,
			src, src_port, dst, dst_port, client_ip, client_port, remote_ip, remote_port, service_port,
			input_interface, output_interface, chain, action, rule_id, rule_name, reason, kind, label,
			tcp_flags, icmp_type, icmp_code, event_count, bytes
		FROM firewall_events
		WHERE last_seen >= ? AND last_seen <= ?
		ORDER BY last_seen `+order+`, sequence `+order+` LIMIT ?`,
		filter.Since.UTC().Format(time.RFC3339Nano), filter.Until.UTC().Format(time.RFC3339Nano), filter.Limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]model.FirewallEvent, 0)
	for rows.Next() {
		var event model.FirewallEvent
		var sequence, count, bytes int64
		var firstSeen, lastSeen, mode string
		if err := rows.Scan(
			&event.ID, &sequence, &firstSeen, &lastSeen, &mode, &event.Direction, &event.Family, &event.Protocol,
			&event.Src, &event.SrcPort, &event.Dst, &event.DstPort,
			&event.ClientIP, &event.ClientPort, &event.RemoteIP, &event.RemotePort, &event.ServicePort,
			&event.InputInterface, &event.OutputInterface, &event.Chain, &event.Action,
			&event.RuleID, &event.RuleName, &event.Reason, &event.Kind, &event.Label,
			&event.TCPFlags, &event.ICMPType, &event.ICMPCode, &count, &bytes,
		); err != nil {
			return nil, err
		}
		event.Sequence = uint64(max(sequence, 0))
		event.Count = uint64(max(count, 0))
		event.Bytes = uint64(max(bytes, 0))
		event.Mode = model.OperatingMode(mode)
		event.FirstSeen, _ = time.Parse(time.RFC3339Nano, firstSeen)
		event.LastSeen, _ = time.Parse(time.RFC3339Nano, lastSeen)
		result = append(result, event)
	}
	return result, rows.Err()
}

func (s *DB) DeleteOldFirewallEvents(retentionDays int) error {
	if retentionDays <= 0 {
		retentionDays = 90
	}
	cutoff := time.Now().UTC().Add(-time.Duration(retentionDays) * 24 * time.Hour).Format(time.RFC3339Nano)
	_, err := s.db.Exec(`DELETE FROM firewall_events WHERE last_seen < ?`, cutoff)
	return err
}

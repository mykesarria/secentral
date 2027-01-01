package store

import (
	"database/sql"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/secentral/secentral/internal/api"
	_ "modernc.org/sqlite"
)

func TestConnectionLogMigrationAndRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacy.Exec(`CREATE TABLE connection_logs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ts TEXT NOT NULL,
		protocol TEXT NOT NULL,
		src TEXT NOT NULL,
		src_port TEXT NOT NULL,
		dst TEXT NOT NULL,
		dst_port TEXT NOT NULL,
		dst_host TEXT NOT NULL,
		state TEXT NOT NULL,
		ttl INTEGER NOT NULL,
		bytes_up INTEGER NOT NULL,
		bytes_dn INTEGER NOT NULL
	)`)
	if err != nil {
		legacy.Close()
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open migrated database: %v", err)
	}
	defer db.Close()

	now := time.Now().UTC().Truncate(time.Second)
	want := api.ConnectionLog{
		TS:                   now.Format(time.RFC3339),
		FirstSeen:            now.Add(-time.Minute).Format(time.RFC3339),
		LastSeen:             now.Format(time.RFC3339),
		Mode:                 "host",
		Direction:            "outbound",
		Protocol:             "tcp",
		Src:                  "192.0.2.10",
		SrcPort:              "49152",
		Dst:                  "203.0.113.20",
		DstPort:              "443",
		ClientIP:             "192.0.2.10",
		ClientPort:           "49152",
		RemoteIP:             "203.0.113.20",
		RemotePort:           "443",
		ServicePort:          "443",
		DstHost:              "api.example.test",
		Domain:               "api.example.test",
		RemoteHost:           "edge-20.example.net",
		RemoteHostSource:     "ptr",
		RemoteHostConfidence: "low",
		RemoteHostObservedAt: now.Add(-30 * time.Second).Format(time.RFC3339),
		LocalHost:            "secentral-test",
		DNSAliases:           []string{"edge.example.test"},
		DNSQueryType:         "A",
		DNSSource:            "dnstap",
		DNSConfidence:        "high",
		DNSObservedAt:        now.Add(-45 * time.Second).Format(time.RFC3339),
		Service:              "HTTPS",
		ProcessPID:           1234,
		ProcessUID:           1000,
		ProcessName:          "browser",
		ProcessUser:          "alice",
		State:                "established",
		TTL:                  120,
		BytesUp:              1024,
		BytesDn:              4096,
		NAT:                  true,
	}
	if err := db.InsertConnectionLog(want); err != nil {
		t.Fatalf("InsertConnectionLog: %v", err)
	}

	logs, err := db.ListConnectionLogs(api.ConnectionLogFilter{Since: now.Add(-10 * time.Minute), Until: now.Add(time.Minute), Limit: 100, Order: "newest"})
	if err != nil {
		t.Fatalf("ListConnectionLogs: %v", err)
	}
	if len(logs) != 1 {
		t.Fatalf("logs = %d, want 1", len(logs))
	}
	got := logs[0]
	if got.Mode != want.Mode || got.Direction != want.Direction || got.DstHost != want.DstHost ||
		got.Domain != want.Domain || got.RemoteHost != want.RemoteHost ||
		got.RemoteHostSource != want.RemoteHostSource || got.RemoteHostConfidence != want.RemoteHostConfidence ||
		got.RemoteHostObservedAt != want.RemoteHostObservedAt || got.LocalHost != want.LocalHost ||
		got.DNSQueryType != want.DNSQueryType || got.DNSSource != want.DNSSource ||
		got.DNSConfidence != want.DNSConfidence || got.DNSObservedAt != want.DNSObservedAt ||
		got.ProcessPID != want.ProcessPID || got.ProcessUID != want.ProcessUID || got.ProcessName != want.ProcessName ||
		got.ProcessUser != want.ProcessUser || got.NAT != want.NAT {
		t.Fatalf("round trip mismatch: got %+v want %+v", got, want)
	}
	if !reflect.DeepEqual(got.DNSAliases, want.DNSAliases) {
		t.Fatalf("DNSAliases = %#v, want %#v", got.DNSAliases, want.DNSAliases)
	}
}

func TestListConnectionLogsSupportsCustomRangeAndOrder(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	base := time.Now().UTC().Truncate(time.Second)
	for index, offset := range []time.Duration{-3 * time.Hour, -2 * time.Hour, -time.Hour} {
		when := base.Add(offset)
		entry := api.ConnectionLog{
			TS: when.Format(time.RFC3339), FirstSeen: when.Add(-time.Minute).Format(time.RFC3339), LastSeen: when.Format(time.RFC3339),
			Mode: "host", Direction: "outbound", Protocol: "tcp", Src: "192.0.2.10", SrcPort: "50000",
			Dst: "203.0.113." + string(rune('1'+index)), DstPort: "443", RemoteIP: "203.0.113.20", RemotePort: "443",
			ServicePort: "443", State: "TIME_WAIT",
		}
		if err := db.InsertConnectionLog(entry); err != nil {
			t.Fatal(err)
		}
	}

	newest, err := db.ListConnectionLogs(api.ConnectionLogFilter{Since: base.Add(-4 * time.Hour), Until: base, Limit: 10, Order: "newest"})
	if err != nil {
		t.Fatal(err)
	}
	if len(newest) != 3 || newest[0].LastSeen != base.Add(-time.Hour).Format(time.RFC3339) {
		t.Fatalf("unexpected newest order: %#v", newest)
	}
	oldest, err := db.ListConnectionLogs(api.ConnectionLogFilter{Since: base.Add(-150 * time.Minute), Until: base, Limit: 10, Order: "oldest"})
	if err != nil {
		t.Fatal(err)
	}
	if len(oldest) != 2 || oldest[0].LastSeen != base.Add(-2*time.Hour).Format(time.RFC3339) {
		t.Fatalf("unexpected filtered oldest order: %#v", oldest)
	}
}

func TestAggregateConnectionTimelineUsesAllRowsAndFilters(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "timeline.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	base := time.Now().UTC().Truncate(time.Second)
	entries := []api.ConnectionLog{
		{
			TS:       base.Add(-50 * time.Minute).Format(time.RFC3339),
			LastSeen: base.Add(-50 * time.Minute).Format(time.RFC3339),
			Mode:     "host", Direction: "outbound", Protocol: "tcp",
			ClientIP: "192.0.2.10", RemoteIP: "203.0.113.10",
			ServicePort: "443", DstHost: "one.example", State: "ESTABLISHED",
		},
		{
			TS:       base.Add(-40 * time.Minute).Format(time.RFC3339),
			LastSeen: base.Add(-40 * time.Minute).Format(time.RFC3339),
			Mode:     "host", Direction: "inbound", Protocol: "tcp",
			ClientIP: "192.0.2.10", RemoteIP: "203.0.113.11",
			ServicePort: "22", DstHost: "two.example", State: "SYN_SENT",
		},
		{
			TS:       base.Add(-10 * time.Minute).Format(time.RFC3339),
			LastSeen: base.Add(-10 * time.Minute).Format(time.RFC3339),
			Mode:     "host", Direction: "outbound", Protocol: "udp",
			ClientIP: "192.0.2.10", RemoteIP: "203.0.113.12",
			ServicePort: "53", DstHost: "dns.example",
		},
		{
			TS:       base.Add(-9 * time.Minute).Format(time.RFC3339),
			LastSeen: base.Add(-9 * time.Minute).Format(time.RFC3339),
			Mode:     "host", Direction: "outbound", Protocol: "udp",
			ClientIP: "192.0.2.10", RemoteIP: "203.0.113.13",
			ServicePort: "443", DstHost: "quic.example",
		},
		{
			TS:       base.Add(-8 * time.Minute).Format(time.RFC3339),
			LastSeen: base.Add(-8 * time.Minute).Format(time.RFC3339),
			Mode:     "host", Direction: "outbound", Protocol: "udp",
			ClientIP: "192.0.2.10", RemoteIP: "203.0.113.14",
			ServicePort: "123", DstHost: "ntp.example",
		},
		{
			TS:       base.Add(-7 * time.Minute).Format(time.RFC3339),
			LastSeen: base.Add(-7 * time.Minute).Format(time.RFC3339),
			Mode:     "host", Direction: "outbound", Protocol: "tcp",
			ClientIP: "192.0.2.10", RemoteIP: "203.0.113.15",
			ServicePort: "8080", DstHost: "http.example", State: "TIME_WAIT",
		},
		{
			TS:       base.Add(-6 * time.Minute).Format(time.RFC3339),
			LastSeen: base.Add(-6 * time.Minute).Format(time.RFC3339),
			Mode:     "host", Direction: "outbound", Protocol: "esp",
			ClientIP: "192.0.2.10", RemoteIP: "203.0.113.16",
			DstHost: "vpn.example",
		},
		{
			TS:       base.Add(-5 * time.Minute).Format(time.RFC3339),
			LastSeen: base.Add(-5 * time.Minute).Format(time.RFC3339),
			Mode:     "host", Direction: "local", Protocol: "tcp",
			ClientIP: "127.0.0.1", RemoteIP: "127.0.0.1",
			ServicePort: "8080", DstHost: "localhost", State: "CLOSE_WAIT",
		},
	}
	for _, entry := range entries {
		if err := db.InsertConnectionLog(entry); err != nil {
			t.Fatal(err)
		}
	}

	points, err := db.AggregateConnectionTimeline(api.ConnectionTimelineFilter{
		Since: base.Add(-time.Hour), Until: base,
		BucketSeconds: 15 * 60, BucketCount: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	var total, tcp, udp, otherProtocol int
	var https, http, dns, ssh, ntp, quic, servicesOther int
	var established, synSent int
	for _, point := range points {
		total += point.Total
		tcp += point.TCP
		udp += point.UDP
		otherProtocol += point.OtherProtocol
		https += point.ServiceHTTPS
		http += point.ServiceHTTP
		dns += point.ServiceDNS
		ssh += point.ServiceSSH
		ntp += point.ServiceNTP
		quic += point.ServiceQUIC
		servicesOther += point.ServiceOther
		established += point.Established
		synSent += point.SYNSent
	}
	if total != 7 || tcp != 3 || udp != 3 || otherProtocol != 1 ||
		https != 1 || http != 1 || dns != 1 || ssh != 1 ||
		ntp != 1 || quic != 1 || servicesOther != 1 ||
		established != 1 || synSent != 1 {
		t.Fatalf("unexpected timeline totals: %+v", points)
	}

	filtered, err := db.AggregateConnectionTimeline(api.ConnectionTimelineFilter{
		Since: base.Add(-time.Hour), Until: base,
		BucketSeconds: 15 * 60, BucketCount: 4,
		Protocol: "tcp", Direction: "outbound", DomainOnly: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	filteredTotal := 0
	for _, point := range filtered {
		filteredTotal += point.Total
	}
	if filteredTotal != 2 {
		t.Fatalf("filtered timeline total = %d, want 2: %+v", filteredTotal, filtered)
	}

	bulkTimestamp := base.Add(-20 * time.Minute).Format(time.RFC3339)
	if _, err := db.db.Exec(`
		WITH digits(value) AS (
			VALUES (0), (1), (2), (3), (4), (5), (6), (7), (8), (9)
		)
		INSERT INTO connection_logs (
			ts, last_seen, protocol, src, src_port, dst, dst_port,
			dst_host, state, ttl, bytes_up, bytes_dn
		)
		SELECT ?, ?, 'icmp', '192.0.2.10', '', '203.0.113.20', '',
			'', '', 0, 0, 0
		FROM digits AS a
		CROSS JOIN digits AS b
		CROSS JOIN digits AS c
		CROSS JOIN digits AS d
		CROSS JOIN digits AS e
		LIMIT 10001
	`, bulkTimestamp, bulkTimestamp); err != nil {
		t.Fatal(err)
	}

	allRows, err := db.AggregateConnectionTimeline(api.ConnectionTimelineFilter{
		Since: base.Add(-time.Hour), Until: base,
		BucketSeconds: 15 * 60, BucketCount: 4,
		Protocol: "icmp",
	})
	if err != nil {
		t.Fatal(err)
	}
	allRowsTotal, icmp, otherProtocol, serviceICMP, serviceOther := 0, 0, 0, 0, 0
	for _, point := range allRows {
		allRowsTotal += point.Total
		icmp += point.ICMP
		otherProtocol += point.OtherProtocol
		serviceICMP += point.ServiceICMP
		serviceOther += point.ServiceOther
	}
	if allRowsTotal != 10001 || icmp != 10001 || otherProtocol != 0 ||
		serviceICMP != 10001 || serviceOther != 0 {
		t.Fatalf("unexpected ICMP aggregation: %+v", allRows)
	}

	top, err := db.AggregateTopConnections(api.ConnectionTimelineFilter{
		Since: base.Add(-time.Hour), Until: base,
		Protocol: "icmp",
	}, 25)
	if err != nil {
		t.Fatal(err)
	}
	if len(top) != 1 ||
		top[0].RemoteIP != "203.0.113.20" ||
		top[0].Count != 10001 {
		t.Fatalf("unexpected top connections: %+v", top)
	}
}

func TestConnectionAggregationsDoNotTreatHostIdentityAsDomain(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "domain-vs-host.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	now := time.Now().UTC().Truncate(time.Second)
	entries := []api.ConnectionLog{
		{
			TS: now.Add(-3 * time.Minute).Format(time.RFC3339), LastSeen: now.Add(-3 * time.Minute).Format(time.RFC3339),
			Mode: "host", Direction: "outbound", Protocol: "tcp", ClientIP: "192.0.2.10",
			RemoteIP: "203.0.113.10", ServicePort: "443", DstHost: "api.example.test",
			DNSSource: "dnstap", DNSConfidence: "high", Service: "HTTPS",
		},
		{
			TS: now.Add(-2 * time.Minute).Format(time.RFC3339), LastSeen: now.Add(-2 * time.Minute).Format(time.RFC3339),
			Mode: "host", Direction: "outbound", Protocol: "tcp", ClientIP: "192.0.2.10",
			RemoteIP: "203.0.113.20", ServicePort: "443", DstHost: "edge-20.example.net",
			DNSSource: "ptr", DNSConfidence: "low", Service: "HTTPS",
		},
		{
			TS: now.Add(-time.Minute).Format(time.RFC3339), LastSeen: now.Add(-time.Minute).Format(time.RFC3339),
			Mode: "host", Direction: "inbound", Protocol: "tcp", ClientIP: "192.0.2.10",
			RemoteIP: "192.0.2.50", ServicePort: "22", DstHost: "notebook-ti",
			DNSSource: "dhcp", DNSConfidence: "high", Service: "SSH",
		},
		{
			TS: now.Add(-30 * time.Second).Format(time.RFC3339), LastSeen: now.Add(-30 * time.Second).Format(time.RFC3339),
			Mode: "host", Direction: "outbound", Protocol: "tcp", ClientIP: "192.0.2.10",
			RemoteIP: "203.0.113.30", ServicePort: "443", DstHost: "peer-30.example.net",
			RemoteHost: "peer-30.example.net", RemoteHostSource: "ptr", RemoteHostConfidence: "low", Service: "HTTPS",
		},
	}
	for _, entry := range entries {
		if err := db.InsertConnectionLog(entry); err != nil {
			t.Fatal(err)
		}
	}

	points, err := db.AggregateConnectionTimeline(api.ConnectionTimelineFilter{
		Since: now.Add(-10 * time.Minute), Until: now, BucketSeconds: 60, BucketCount: 10,
		DomainOnly: true, IncludeLocal: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, point := range points {
		total += point.Total
	}
	if total != 1 {
		t.Fatalf("domain-only timeline counted host identities: got %d want 1; points=%+v", total, points)
	}

	top, err := db.AggregateTopConnections(api.ConnectionTimelineFilter{
		Since: now.Add(-10 * time.Minute), Until: now, IncludeLocal: true,
	}, 10)
	if err != nil {
		t.Fatal(err)
	}
	byIP := make(map[string]api.ConnectionTopItem, len(top))
	for _, item := range top {
		byIP[item.RemoteIP] = item
	}
	if got := byIP["203.0.113.10"]; got.Domain != "api.example.test" {
		t.Fatalf("real DNS domain was not preserved: %+v", got)
	}
	if got := byIP["203.0.113.20"]; got.Domain != "" {
		t.Fatalf("PTR hostname leaked into top-connections domain: %+v", got)
	}
	if got := byIP["192.0.2.50"]; got.Domain != "" {
		t.Fatalf("DHCP hostname leaked into top-connections domain: %+v", got)
	}
	if got := byIP["203.0.113.30"]; got.Domain != "" {
		t.Fatalf("explicit remote hostname leaked into top-connections domain: %+v", got)
	}
}

func TestConnectionHistoryStoresDomainAndRemoteIdentityIndependently(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "dual-identity.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	now := time.Now().UTC().Truncate(time.Second)
	entry := api.ConnectionLog{
		TS: now.Format(time.RFC3339), LastSeen: now.Format(time.RFC3339),
		Mode: "host", Direction: "outbound", Protocol: "tcp",
		Src: "192.0.2.10", SrcPort: "50000", Dst: "203.0.113.20", DstPort: "443",
		ClientIP: "192.0.2.10", RemoteIP: "203.0.113.20", RemotePort: "443", ServicePort: "443",
		DstHost: "api.example.test", Domain: "api.example.test",
		DNSSource: "dnstap", DNSConfidence: "high", DNSObservedAt: now.Add(-time.Second).Format(time.RFC3339),
		RemoteHost: "edge-20.example.net", RemoteHostSource: "ptr", RemoteHostConfidence: "low",
		RemoteHostObservedAt: now.Add(-2 * time.Second).Format(time.RFC3339),
		LocalHost:            "secentral-test", Service: "HTTPS", State: "CLOSE",
	}
	if err := db.InsertConnectionLog(entry); err != nil {
		t.Fatal(err)
	}
	logs, err := db.ListConnectionLogs(api.ConnectionLogFilter{
		Since: now.Add(-time.Minute), Until: now.Add(time.Minute), Limit: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 {
		t.Fatalf("logs = %d, want 1", len(logs))
	}
	got := logs[0]
	if got.Domain != entry.Domain || got.RemoteHost != entry.RemoteHost ||
		got.DNSSource != entry.DNSSource || got.RemoteHostSource != entry.RemoteHostSource ||
		got.DNSObservedAt != entry.DNSObservedAt || got.RemoteHostObservedAt != entry.RemoteHostObservedAt ||
		got.LocalHost != entry.LocalHost {
		t.Fatalf("independent identity fields lost: got %+v want %+v", got, entry)
	}
}

package store

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/secentral/secentral/internal/api"
)

func TestDashboardMetricHistoryMigratesLANColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dashboard-legacy.db")
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacy.Exec(`
		CREATE TABLE dashboard_metric_samples (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ts INTEGER NOT NULL,
			cpu_percent REAL NOT NULL DEFAULT 0,
			memory_percent REAL NOT NULL DEFAULT 0,
			disk_percent REAL NOT NULL DEFAULT 0,
			rx_mbps REAL NOT NULL DEFAULT 0,
			tx_mbps REAL NOT NULL DEFAULT 0,
			traffic_available INTEGER NOT NULL DEFAULT 0,
			rx_bytes INTEGER NOT NULL DEFAULT 0,
			tx_bytes INTEGER NOT NULL DEFAULT 0,
			disk_read_mbps REAL NOT NULL DEFAULT 0,
			disk_write_mbps REAL NOT NULL DEFAULT 0,
			conntrack_total INTEGER NOT NULL DEFAULT 0,
			dns_available INTEGER NOT NULL DEFAULT 0,
			dns_blocked_total INTEGER NOT NULL DEFAULT 0,
			dns_allowed_total INTEGER NOT NULL DEFAULT 0,
			dns_blocked INTEGER NOT NULL DEFAULT 0,
			dns_allowed INTEGER NOT NULL DEFAULT 0
		) STRICT
	`)
	if err != nil {
		legacy.Close()
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	rows, err := db.RawDB().Query(`PRAGMA table_info(dashboard_metric_samples)`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	columns := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, columnType string
		var notNull, primaryKey int
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			t.Fatal(err)
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, column := range []string{
		"lan_rx_mbps", "lan_tx_mbps", "lan_traffic_available",
		"lan_rx_bytes", "lan_tx_bytes",
	} {
		if !columns[column] {
			t.Fatalf("legacy dashboard history is missing migrated column %q", column)
		}
	}
}

func TestDashboardMetricTimelineAggregation(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "dashboard.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	base := time.Now().UTC().Truncate(time.Second)
	samples := []api.DashboardMetricSample{
		{
			Timestamp:           base.Add(-50 * time.Minute),
			CPUPercent:          10,
			MemoryPercent:       30,
			DiskPercent:         40,
			RXMbps:              2,
			TXMbps:              1,
			TrafficAvailable:    true,
			RXBytes:             2000,
			TXBytes:             1000,
			LANRXMbps:           4,
			LANTXMbps:           2,
			LANTrafficAvailable: true,
			LANRXBytes:          4000,
			LANTXBytes:          2000,
			DiskReadMbps:        0.5,
			DiskWriteMbps:       0.25,
			ConntrackTotal:      20,
			DNSAvailable:        true,
			DNSBlockedTotal:     100,
			DNSAllowedTotal:     900,
			DNSBlocked:          2,
			DNSAllowed:          18,
		},
		{
			Timestamp:           base.Add(-45 * time.Minute),
			CPUPercent:          30,
			MemoryPercent:       50,
			DiskPercent:         60,
			RXMbps:              6,
			TXMbps:              3,
			TrafficAvailable:    true,
			RXBytes:             6000,
			TXBytes:             3000,
			LANRXMbps:           8,
			LANTXMbps:           4,
			LANTrafficAvailable: true,
			LANRXBytes:          8000,
			LANTXBytes:          4000,
			DiskReadMbps:        1.5,
			DiskWriteMbps:       0.75,
			ConntrackTotal:      40,
			DNSAvailable:        true,
			DNSBlockedTotal:     103,
			DNSAllowedTotal:     927,
			DNSBlocked:          3,
			DNSAllowed:          27,
		},
		{
			Timestamp:        base.Add(-10 * time.Minute),
			CPUPercent:       80,
			MemoryPercent:    70,
			DiskPercent:      65,
			RXMbps:           10,
			TXMbps:           5,
			TrafficAvailable: true,
			RXBytes:          10000,
			TXBytes:          5000,
			ConntrackTotal:   60,
			DNSBlocked:       4,
			DNSAllowed:       36,
		},
	}
	for _, sample := range samples {
		if err := db.InsertDashboardMetricSample(sample); err != nil {
			t.Fatal(err)
		}
	}

	points, err := db.AggregateDashboardTimeline(
		api.DashboardTimelineFilter{
			Since:         base.Add(-60 * time.Minute),
			Until:         base,
			BucketSeconds: 30 * 60,
			BucketCount:   2,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(points) != 2 {
		t.Fatalf("points = %d, want 2: %+v", len(points), points)
	}

	first := points[0]
	if first.Samples != 2 ||
		first.CPUPercent != 20 ||
		first.MemoryPercent != 40 ||
		first.RXMbps != 6 || // MAX(2, 6) = 6
		first.TXMbps != 3 || // MAX(1, 3) = 3
		first.TrafficAvailable != 2 ||
		first.RXBytes != 8000 ||
		first.TXBytes != 4000 ||
		first.LANRXMbps != 8 || // MAX(4, 8) = 8
		first.LANTXMbps != 4 || // MAX(2, 4) = 4
		first.LANTrafficAvailable != 2 ||
		first.LANRXBytes != 12000 ||
		first.LANTXBytes != 6000 ||
		first.ConntrackTotal != 30 ||
		first.DNSAvailable != 2 ||
		first.DNSBlocked != 5 ||
		first.DNSAllowed != 45 {
		t.Fatalf("unexpected first aggregate: %+v", first)
	}
	second := points[1]
	if second.Samples != 1 ||
		second.CPUPercent != 80 ||
		second.RXMbps != 10 ||
		second.TrafficAvailable != 1 ||
		second.RXBytes != 10000 ||
		second.TXBytes != 5000 ||
		second.LANTrafficAvailable != 0 ||
		second.LANRXBytes != 0 ||
		second.LANTXBytes != 0 ||
		second.DNSAvailable != 0 ||
		second.DNSBlocked != 4 ||
		second.DNSAllowed != 36 {
		t.Fatalf("unexpected second aggregate: %+v", second)
	}
}

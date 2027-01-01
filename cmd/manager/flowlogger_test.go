package main

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/secentral/secentral/internal/api"
	"github.com/secentral/secentral/internal/store"
)

func testConnectionView(now time.Time) api.ConnectionView {
	dnsObserved := now.Add(-20 * time.Second)
	remoteObserved := now.Add(-10 * time.Second)
	return api.ConnectionView{
		ID:                   "flow-1",
		Mode:                 "host",
		Direction:            "outbound",
		Protocol:             "tcp",
		Src:                  "192.0.2.10",
		SrcPort:              "50000",
		Dst:                  "203.0.113.20",
		DstPort:              "443",
		ClientIP:             "192.0.2.10",
		ClientPort:           "50000",
		RemoteIP:             "203.0.113.20",
		RemotePort:           "443",
		ServicePort:          "443",
		Domain:               "api.example.test",
		RemoteHost:           "edge-20.example.net",
		RemoteHostSource:     "ptr",
		RemoteHostConfidence: "low",
		RemoteHostObservedAt: &remoteObserved,
		LocalHost:            "secentral-test",
		DNSAliases:           []string{"edge.example.test"},
		DNSQueryType:         "A",
		DNSSource:            "dnstap",
		DNSConfidence:        "high",
		DNSObservedAt:        &dnsObserved,
		Service:              "HTTPS",
		FirstSeen:            now.Add(-time.Minute),
		LastSeen:             now,
		ProcessPID:           1234,
		ProcessUID:           1000,
		ProcessName:          "browser",
		ProcessUser:          "alice",
		State:                "ESTABLISHED",
		BytesUp:              1024,
		BytesDn:              4096,
	}
}

func TestConnectionLogFromViewPreservesIndependentIdentity(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	entry := connectionLogFromView(testConnectionView(now), now)
	if entry.Domain != "api.example.test" {
		t.Fatalf("Domain = %q", entry.Domain)
	}
	if entry.RemoteHost != "edge-20.example.net" || entry.RemoteHostSource != "ptr" {
		t.Fatalf("remote host identity = %q source=%q", entry.RemoteHost, entry.RemoteHostSource)
	}
	if entry.DstHost != entry.Domain {
		t.Fatalf("legacy DstHost = %q, want DNS domain %q", entry.DstHost, entry.Domain)
	}
	if entry.DNSObservedAt == "" || entry.RemoteHostObservedAt == "" {
		t.Fatal("identity observation timestamps were not preserved")
	}
}

func TestFlowLoggerStopAndFlushPersistsActiveConnections(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "flowlogger.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	now := time.Now().UTC().Truncate(time.Second)
	connection := testConnectionView(now)
	logger := NewFlowLogger(nil, db, nil)
	logger.active[flowLoggerKey(connection)] = connection
	if got := logger.StopAndFlush(); got != 1 {
		t.Fatalf("StopAndFlush() = %d, want 1", got)
	}
	logs, err := db.ListConnectionLogs(api.ConnectionLogFilter{
		Since: now.Add(-2 * time.Minute), Until: now.Add(2 * time.Minute), Limit: 10, Order: "newest",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 {
		t.Fatalf("persisted logs = %d, want 1", len(logs))
	}
	if logs[0].Domain != connection.Domain || logs[0].RemoteHost != connection.RemoteHost {
		t.Fatalf("persisted identity mismatch: %+v", logs[0])
	}
}

func TestFlowLoggerPrunesDashboardSamplesWithConfiguredRetention(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "flowlogger.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.SetConfig("conn_retention_days", "1"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for _, timestamp := range []time.Time{now.AddDate(0, 0, -2), now} {
		if err := db.InsertDashboardMetricSample(api.DashboardMetricSample{Timestamp: timestamp}); err != nil {
			t.Fatal(err)
		}
	}

	logger := NewFlowLogger(nil, db, nil)
	logger.prune()

	var count int
	if err := db.RawDB().QueryRow(`SELECT COUNT(*) FROM dashboard_metric_samples`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("dashboard samples after configured one-day prune = %d, want 1", count)
	}
}

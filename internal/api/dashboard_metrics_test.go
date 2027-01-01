package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type dashboardTimelineStore struct {
	filter DashboardTimelineFilter
}

type dashboardHistoryWriter struct {
	samples        []DashboardMetricSample
	retentionDays  int
	configuredDays string
}

func (w *dashboardHistoryWriter) InsertDashboardMetricSample(
	sample DashboardMetricSample,
) error {
	w.samples = append(w.samples, sample)
	return nil
}

func (w *dashboardHistoryWriter) DeleteOldDashboardMetricSamples(
	days int,
) error {
	w.retentionDays = days
	return nil
}

func (w *dashboardHistoryWriter) GetConfig(key string, dst any) error {
	if key != configRetentionDays {
		return nil
	}
	if target, ok := dst.(*string); ok {
		*target = w.configuredDays
	}
	return nil
}

func (s *dashboardTimelineStore) AggregateDashboardTimeline(
	filter DashboardTimelineFilter,
) ([]DashboardTimelinePoint, error) {
	s.filter = filter
	return []DashboardTimelinePoint{{
		BucketIndex:         2,
		Samples:             2,
		CPUPercent:          12.5,
		MemoryPercent:       33,
		RXMbps:              4.5,
		TXMbps:              1.5,
		TrafficAvailable:    2,
		RXBytes:             4096,
		TXBytes:             2048,
		LANRXMbps:           2.5,
		LANTXMbps:           4.5,
		LANTrafficAvailable: 2,
		LANRXBytes:          1024,
		LANTXBytes:          3072,
		ConntrackTotal:      18,
		DNSAvailable:        2,
		DNSBlocked:          3,
		DNSAllowed:          21,
	}}, nil
}

func TestDecodeDashboardMetricSampleSelectsModeInterfaces(t *testing.T) {
	const metrics = `{
		"cpu_percent": 12.5,
		"mem_percent": 42,
		"disk_percent": 31,
		"disk_read_mbps": 1.25,
		"disk_write_mbps": 0.75,
		"timestamp_ms": 1760000000000,
		"conntrack": {"total": 27},
		"dns_policy": {
			"available": true,
			"blocked_total": 9,
			"allowed_total": 91
		},
		"interfaces": [
			{"name": "lo", "rx_mbps": 99, "tx_mbps": 99},
			{
				"name": "wan0",
				"role": "wan",
				"rx_mbps": 8,
				"tx_mbps": 2,
				"rx_bytes": 8000,
				"tx_bytes": 2000
			},
			{
				"name": "lan0",
				"role": "lan",
				"rx_mbps": 3,
				"tx_mbps": 7,
				"rx_bytes": 3000,
				"tx_bytes": 7000
			}
		]
	}`

	for _, test := range []struct {
		name   string
		mode   string
		wantTX float64
	}{
		{name: "host uses primary upload", mode: "host", wantTX: 2},
		{name: "gateway uses WAN upload", mode: "gateway", wantTX: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			var payload map[string]any
			if err := json.Unmarshal([]byte(metrics), &payload); err != nil {
				t.Fatal(err)
			}
			payload["mode"] = test.mode
			raw, err := json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}

			sample, err := DecodeDashboardMetricSample(raw)
			if err != nil {
				t.Fatal(err)
			}
			if sample.RXMbps != 8 || sample.TXMbps != test.wantTX {
				t.Fatalf(
					"traffic = %.2f/%.2f, want 8.00/%.2f",
					sample.RXMbps,
					sample.TXMbps,
					test.wantTX,
				)
			}
			wantTXBytes := uint64(2000)
			if sample.RXBytesTotal != 8000 ||
				sample.TXBytesTotal != wantTXBytes {
				t.Fatalf(
					"unexpected traffic counters: %+v",
					sample,
				)
			}
			if test.mode == "gateway" &&
				(!sample.LANTrafficObserved || sample.LANRXMbps != 3 ||
					sample.LANTXMbps != 7 || sample.LANRXBytesTotal != 3000 ||
					sample.LANTXBytesTotal != 7000) {
				t.Fatalf("unexpected LAN traffic: %+v", sample)
			}
			if !sample.DNSAvailable ||
				sample.DNSBlockedTotal != 9 ||
				sample.DNSAllowedTotal != 91 {
				t.Fatalf("unexpected DNS counters: %+v", sample)
			}
			if sample.ConntrackTotal != 27 ||
				sample.Timestamp.UnixMilli() != 1760000000000 {
				t.Fatalf("unexpected compact sample: %+v", sample)
			}
		})
	}
}

func TestDashboardTimelineFillsBuckets(t *testing.T) {
	store := &dashboardTimelineStore{}
	handler := NewDashboardHandler(store)
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/dashboard/timeline?minutes=60&buckets=30",
		nil,
	)
	response := httptest.NewRecorder()

	handler.GetTimeline(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf(
			"status = %d, want %d: %s",
			response.Code,
			http.StatusOK,
			response.Body.String(),
		)
	}
	var payload struct {
		From          time.Time                `json:"from"`
		To            time.Time                `json:"to"`
		BucketSeconds int                      `json:"bucket_seconds"`
		Security      string                   `json:"security_source"`
		Points        []DashboardTimelinePoint `json:"points"`
	}
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Points) != 30 ||
		payload.BucketSeconds < 1 ||
		payload.Security != "dnstap-rpz-ra" {
		t.Fatalf("unexpected timeline shape: %+v", payload)
	}
	if payload.Points[2].Samples != 2 ||
		payload.Points[2].DNSAvailable != 2 ||
		payload.Points[2].DNSBlocked != 3 ||
		payload.Points[2].DNSAllowed != 21 ||
		payload.Points[2].TrafficAvailable != 2 ||
		payload.Points[2].RXBytes != 4096 ||
		payload.Points[2].TXBytes != 2048 {
		t.Fatalf(
			"aggregated bucket was not preserved: %+v",
			payload.Points[2],
		)
	}
	if payload.Points[2].LANTrafficAvailable != 2 ||
		payload.Points[2].LANRXBytes != 1024 ||
		payload.Points[2].LANTXBytes != 3072 {
		t.Fatalf("LAN aggregate was not preserved: %+v", payload.Points[2])
	}
	if payload.Points[1].Samples != 0 ||
		payload.Points[1].Timestamp.IsZero() {
		t.Fatalf(
			"empty bucket was not filled correctly: %+v",
			payload.Points[1],
		)
	}
	if store.filter.BucketCount != 30 ||
		store.filter.BucketSeconds != payload.BucketSeconds ||
		!store.filter.Since.Equal(payload.From) ||
		!store.filter.Until.Equal(payload.To) {
		t.Fatalf("filter was not forwarded: %+v", store.filter)
	}
}

func TestDashboardTimelineUsesNoMoreBucketsThanSamples(t *testing.T) {
	tests := []struct {
		name          string
		rangeSeconds  int
		requested     int
		wantBuckets   int
		wantBucketSec int
	}{
		{
			name:          "15 minutes",
			rangeSeconds:  15 * 60,
			requested:     60,
			wantBuckets:   30,
			wantBucketSec: 30,
		},
		{
			name:          "7 days",
			rangeSeconds:  7 * 24 * 60 * 60,
			requested:     60,
			wantBuckets:   60,
			wantBucketSec: 10080,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			buckets, bucketSeconds := dashboardTimelineBucketShape(
				test.rangeSeconds,
				test.requested,
			)
			if buckets != test.wantBuckets ||
				bucketSeconds != test.wantBucketSec {
				t.Fatalf(
					"shape = (%d, %d), want (%d, %d)",
					buckets,
					bucketSeconds,
					test.wantBuckets,
					test.wantBucketSec,
				)
			}
		})
	}
}

func TestDashboardHistoryStoresDNSAndTrafficCounterDeltas(t *testing.T) {
	writer := &dashboardHistoryWriter{}
	hub := NewHub(nil, writer)
	now := time.Now().UTC()

	payload := func(
		available bool,
		blocked, allowed int,
		rxBytes, txBytes uint64,
	) json.RawMessage {
		raw, err := json.Marshal(map[string]any{
			"timestamp_ms": now.UnixMilli(),
			"dns_policy": map[string]any{
				"available":     available,
				"blocked_total": blocked,
				"allowed_total": allowed,
			},
			"interfaces": []map[string]any{{
				"name":     "eth0",
				"rx_bytes": rxBytes,
				"tx_bytes": txBytes,
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	hub.persistMetrics(payload(true, 10, 90, 1000, 2000), now)
	hub.persistMetrics(
		payload(true, 14, 116, 1450, 2750),
		now.Add(dashboardMetricSampleInterval),
	)

	if len(writer.samples) != 2 {
		t.Fatalf("samples = %d, want 2", len(writer.samples))
	}
	if writer.samples[0].DNSBlocked != 0 ||
		writer.samples[0].DNSAllowed != 0 {
		t.Fatalf(
			"initial snapshot must establish the baseline: %+v",
			writer.samples[0],
		)
	}
	if writer.samples[1].DNSBlocked != 4 ||
		writer.samples[1].DNSAllowed != 26 {
		t.Fatalf(
			"unexpected DNS deltas: %+v",
			writer.samples[1],
		)
	}
	if writer.samples[0].RXBytes != 0 ||
		writer.samples[0].TXBytes != 0 ||
		writer.samples[0].TrafficAvailable ||
		!writer.samples[1].TrafficAvailable ||
		writer.samples[1].RXBytes != 450 ||
		writer.samples[1].TXBytes != 750 {
		t.Fatalf(
			"unexpected traffic deltas: %+v",
			writer.samples,
		)
	}
}

func TestDashboardHistoryResetsCounterDeltasAfterCollectionGap(t *testing.T) {
	writer := &dashboardHistoryWriter{}
	hub := NewHub(nil, writer)
	now := time.Now().UTC()

	payload := func(blocked, allowed int, rxBytes, txBytes uint64) json.RawMessage {
		raw, err := json.Marshal(map[string]any{
			"timestamp_ms": now.UnixMilli(),
			"dns_policy": map[string]any{
				"available":     true,
				"blocked_total": blocked,
				"allowed_total": allowed,
			},
			"interfaces": []map[string]any{{
				"name":     "eth0",
				"rx_bytes": rxBytes,
				"tx_bytes": txBytes,
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	hub.persistMetrics(payload(10, 90, 1000, 2000), now)
	gapTime := now.Add(dashboardCounterContinuityLimit + time.Second)
	hub.persistMetrics(payload(30, 150, 7000, 9000), gapTime)
	hub.persistMetrics(
		payload(34, 159, 7600, 9300),
		gapTime.Add(dashboardMetricSampleInterval),
	)

	if len(writer.samples) != 3 {
		t.Fatalf("samples = %d, want 3", len(writer.samples))
	}
	gap := writer.samples[1]
	if gap.DNSBlocked != 0 || gap.DNSAllowed != 0 || gap.TrafficAvailable ||
		gap.RXBytes != 0 || gap.TXBytes != 0 {
		t.Fatalf("gap must establish new baselines, got %+v", gap)
	}
	afterGap := writer.samples[2]
	if afterGap.DNSBlocked != 4 || afterGap.DNSAllowed != 9 ||
		!afterGap.TrafficAvailable || afterGap.RXBytes != 600 || afterGap.TXBytes != 300 {
		t.Fatalf("continuous sample after gap has incorrect deltas: %+v", afterGap)
	}
}

func TestDashboardHistoryStoresSeparateLANCounterDeltas(t *testing.T) {
	writer := &dashboardHistoryWriter{}
	hub := NewHub(nil, writer)
	now := time.Now().UTC()

	payload := func(lanRX, lanTX uint64) json.RawMessage {
		raw, err := json.Marshal(map[string]any{
			"mode": "gateway",
			"interfaces": []map[string]any{
				{
					"name": "wan0", "role": "wan",
					"rx_bytes": 1000, "tx_bytes": 2000,
				},
				{
					"name": "lan0", "role": "lan",
					"rx_bytes": lanRX, "tx_bytes": lanTX,
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	hub.persistMetrics(payload(3000, 5000), now)
	hub.persistMetrics(
		payload(3400, 5700),
		now.Add(dashboardMetricSampleInterval),
	)

	if len(writer.samples) != 2 {
		t.Fatalf("samples = %d, want 2", len(writer.samples))
	}
	if !writer.samples[0].LANTrafficObserved ||
		writer.samples[0].LANTrafficAvailable ||
		writer.samples[0].LANRXBytes != 0 ||
		writer.samples[0].LANTXBytes != 0 {
		t.Fatalf("first LAN sample must establish a baseline: %+v", writer.samples[0])
	}
	second := writer.samples[1]
	if !second.LANTrafficAvailable || second.LANRXBytes != 400 ||
		second.LANTXBytes != 700 {
		t.Fatalf("unexpected LAN deltas: %+v", second)
	}
}

func TestDashboardHistoryUsesConfiguredRetention(t *testing.T) {
	writer := &dashboardHistoryWriter{configuredDays: "14"}
	hub := NewHub(nil, writer)
	now := time.Now().UTC()
	payload := json.RawMessage(`{"interfaces": []}`)

	hub.persistMetrics(payload, now)

	if writer.retentionDays != 14 {
		t.Fatalf("retention days = %d, want 14", writer.retentionDays)
	}
}

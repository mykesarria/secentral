package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/secentral/secentral/internal/dnsobserver"
)

type fixedDNSTelemetry struct {
	value dnsobserver.Telemetry
}

func (s fixedDNSTelemetry) Telemetry() dnsobserver.Telemetry {
	return s.value
}

func TestApplyDNSTelemetryReplacesGlobalRPZCounters(t *testing.T) {
	source := fixedDNSTelemetry{value: dnsobserver.Telemetry{
		Available:    true,
		Source:       "dnstap-rpz-ra",
		QueriesTotal: 12,
		BlockedTotal: 3,
		AllowedTotal: 9,
		BlockedRate:  0.2,
		AllowedRate:  1.5,
	}}
	payload := applyDNSTelemetry(
		json.RawMessage(`{
			"cpu_percent": 10,
			"dns_policy": {
				"available": true,
				"blocked_total": 0,
				"allowed_total": 0,
				"cache_hits": 60,
				"recursive": 16,
				"nxdomain": 20,
				"category_cache": 60,
				"category_recursive": 16,
				"category_blocked": 4,
				"category_nxdomain": 20,
				"hit_rate_pct": 60
			}
		}`),
		source,
	)

	var result struct {
		CPU       float64 `json:"cpu_percent"`
		DNSPolicy struct {
			Source            string  `json:"source"`
			QueriesTotal      uint64  `json:"queries_total"`
			BlockedTotal      uint64  `json:"blocked_total"`
			AllowedTotal      uint64  `json:"allowed_total"`
			CategoryCache     uint64  `json:"category_cache"`
			CategoryRecursive uint64  `json:"category_recursive"`
			CategoryBlocked   uint64  `json:"category_blocked"`
			CategoryNXDomain  uint64  `json:"category_nxdomain"`
			HitRatePct        float64 `json:"hit_rate_pct"`
		} `json:"dns_policy"`
	}
	if err := json.Unmarshal(payload, &result); err != nil {
		t.Fatal(err)
	}
	if result.CPU != 10 ||
		result.DNSPolicy.Source != "dnstap-rpz-ra" ||
		result.DNSPolicy.QueriesTotal != 12 ||
		result.DNSPolicy.BlockedTotal != 3 ||
		result.DNSPolicy.AllowedTotal != 9 ||
		result.DNSPolicy.CategoryCache != 60 ||
		result.DNSPolicy.CategoryRecursive != 16 ||
		result.DNSPolicy.CategoryBlocked != 4 ||
		result.DNSPolicy.CategoryNXDomain != 20 ||
		result.DNSPolicy.HitRatePct != 60 {
		t.Fatalf("merged metrics = %+v", result)
	}
}

func TestDNSEventsReturnsNewestDnstapDecisions(t *testing.T) {
	now := time.Now().UTC()
	handler := NewDNSHandler(nil, nil, nil, nil)
	handler.SetDNSTelemetry(fixedDNSTelemetry{value: dnsobserver.Telemetry{
		Available: true,
		Running:   true,
		Streams:   1,
		Source:    "dnstap-rpz-ra",
		Recent: []dnsobserver.Event{
			{
				ClientIP:   "192.168.1.20",
				Domain:     "ads.google.com",
				Blocked:    true,
				Action:     "rpz-nxdomain",
				ObservedAt: now,
			},
			{
				ClientIP:   "192.168.1.20",
				Domain:     "allowed.example",
				Action:     "allowed",
				ObservedAt: now.Add(-time.Second),
			},
		},
	}})

	request := httptest.NewRequest(
		http.MethodGet,
		"/api/dns/events?blocked=true&limit=1",
		nil,
	)
	response := httptest.NewRecorder()
	handler.Events(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", response.Code, response.Body.String())
	}
	var payload struct {
		Available bool                `json:"available"`
		Source    string              `json:"source"`
		Events    []dnsobserver.Event `json:"events"`
	}
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if !payload.Available ||
		payload.Source != "dnstap-rpz-ra" ||
		len(payload.Events) != 1 ||
		payload.Events[0].Domain != "ads.google.com" {
		t.Fatalf("events payload = %+v", payload)
	}
}

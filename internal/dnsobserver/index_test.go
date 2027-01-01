package dnsobserver

import (
	"testing"
	"time"
)

func TestIndexKeepsClientSpecificDomainsForSharedIP(t *testing.T) {
	index := NewIndex()
	now := time.Now().UTC().Add(-time.Second)
	index.Add(Observation{ClientIP: "192.168.1.20", QueryName: "alpha.example", AnswerIPs: []string{"203.0.113.50"}, ObservedAt: now, ExpiresAt: now.Add(time.Minute)})
	index.Add(Observation{ClientIP: "192.168.1.30", QueryName: "beta.example", AnswerIPs: []string{"203.0.113.50"}, ObservedAt: now.Add(100 * time.Millisecond), ExpiresAt: now.Add(time.Minute)})

	alpha, ok := index.Lookup("192.168.1.20", "203.0.113.50", now.Add(time.Second))
	if !ok || alpha.Name != "alpha.example" {
		t.Fatalf("alpha resolution = %#v, %v", alpha, ok)
	}
	beta, ok := index.Lookup("192.168.1.30", "203.0.113.50", now.Add(time.Second))
	if !ok || beta.Name != "beta.example" {
		t.Fatalf("beta resolution = %#v, %v", beta, ok)
	}
}

func TestIndexRespectsTTLAndConnectionTime(t *testing.T) {
	index := NewIndex()
	now := time.Now().UTC()
	index.Add(Observation{ClientIP: "127.0.0.1", QueryName: "future.example", AnswerIPs: []string{"198.51.100.10"}, ObservedAt: now.Add(5 * time.Minute), ExpiresAt: now.Add(10 * time.Minute)})
	if _, ok := index.Lookup("127.0.0.1", "198.51.100.10", now); ok {
		t.Fatal("observation far after connection must not match")
	}

	index.Add(Observation{ClientIP: "127.0.0.1", QueryName: "expired.example", AnswerIPs: []string{"198.51.100.11"}, ObservedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Minute)})
	if _, ok := index.Lookup("127.0.0.1", "198.51.100.11", now); ok {
		t.Fatal("expired observation must not match")
	}
}

func TestLookupLoopbackClientForHostMode(t *testing.T) {
	index := NewIndex()
	now := time.Now().UTC().Add(-time.Second)
	index.Add(Observation{ClientIP: "127.0.0.1", QueryName: "host.example", AnswerIPs: []string{"203.0.113.99"}, ObservedAt: now, ExpiresAt: now.Add(time.Minute)})
	resolution, ok := index.LookupLoopbackClient("203.0.113.99", now.Add(time.Second))
	if !ok || resolution.Name != "host.example" {
		t.Fatalf("host fallback = %#v, %v", resolution, ok)
	}
}

func TestLookupAnyClientForGatewayMode(t *testing.T) {
	index := NewIndex()
	now := time.Now().UTC().Add(-time.Second)
	index.Add(Observation{ClientIP: "192.168.10.120", QueryName: "google.com", AnswerIPs: []string{"142.250.219.234"}, ObservedAt: now, ExpiresAt: now.Add(time.Minute)})
	resolution, ok := index.LookupAnyClient("142.250.219.234", now.Add(time.Second))
	if !ok || resolution.Name != "google.com" {
		t.Fatalf("any-client fallback = %#v, %v", resolution, ok)
	}
}

func TestLookupLoopbackClientDoesNotUseLANObservation(t *testing.T) {
	index := NewIndex()
	now := time.Now().UTC().Add(-time.Second)
	index.Add(Observation{ClientIP: "192.168.1.20", QueryName: "lan.example", AnswerIPs: []string{"203.0.113.99"}, ObservedAt: now, ExpiresAt: now.Add(time.Minute)})
	if resolution, ok := index.LookupLoopbackClient("203.0.113.99", now.Add(time.Second)); ok {
		t.Fatalf("LAN observation must not be used for host fallback: %#v", resolution)
	}
}

func TestIndexCountsNegativeDNSResponsesWithoutAddingCorrelation(t *testing.T) {
	index := NewIndex()
	now := time.Now().UTC()
	index.Add(Observation{
		ClientIP:     "192.168.1.20",
		QueryName:    "ads.google.com",
		QueryType:    dnsTypeA,
		ResponseCode: 3,
		Blocked:      true,
		Action:       "rpz-nxdomain",
		ObservedAt:   now,
	})
	index.Add(Observation{
		ClientIP:     "192.168.1.20",
		QueryName:    "allowed.example",
		QueryType:    dnsTypeA,
		ResponseCode: 0,
		Action:       "allowed",
		ObservedAt:   now,
	})

	stats := index.Stats()
	if stats.QueriesTotal != 2 || stats.BlockedTotal != 1 || stats.AllowedTotal != 1 {
		t.Fatalf("stats = %#v", stats)
	}
	if stats.Keys != 0 || stats.Records != 0 {
		t.Fatalf("negative responses must not create IP correlations: %#v", stats)
	}

	telemetry := index.Telemetry(now)
	if len(telemetry.Recent) != 2 || telemetry.Recent[0].Domain != "allowed.example" {
		t.Fatalf("recent events = %#v", telemetry.Recent)
	}
	if telemetry.BlockedRate <= 0 || telemetry.AllowedRate <= 0 {
		t.Fatalf("rates = blocked %f, allowed %f", telemetry.BlockedRate, telemetry.AllowedRate)
	}
}

package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/secentral/secentral/internal/model"
)

type fakeSecurityCorrelationStore struct {
	findings    []model.SecurityFinding
	connections []ConnectionLog
	firewall    []model.FirewallEvent
}

func (f fakeSecurityCorrelationStore) ListSecurityFindings(model.SecurityFindingQuery) ([]model.SecurityFinding, bool, error) {
	return append([]model.SecurityFinding(nil), f.findings...), false, nil
}
func (f fakeSecurityCorrelationStore) ListConnectionLogs(ConnectionLogFilter) ([]ConnectionLog, error) {
	return append([]ConnectionLog(nil), f.connections...), nil
}
func (f fakeSecurityCorrelationStore) ListFirewallEvents(ConnectionLogFilter) ([]model.FirewallEvent, error) {
	return append([]model.FirewallEvent(nil), f.firewall...), nil
}

type fakeSecurityCorrelationSuricata struct {
	page     model.SuricataAlertPage
	tetragon model.TetragonEventPage
}

func (f fakeSecurityCorrelationSuricata) GetSuricataAlerts(context.Context, model.SuricataAlertQuery) (model.SuricataAlertPage, error) {
	return f.page, nil
}
func (f fakeSecurityCorrelationSuricata) GetTetragonEvents(context.Context, model.TetragonEventQuery) (model.TetragonEventPage, error) {
	return f.tetragon, nil
}

func TestSecurityCorrelationsRequireIndependentEvidence(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	store := fakeSecurityCorrelationStore{
		findings: []model.SecurityFinding{
			{ID: "lynis:1:0", Source: "lynis", Class: "posture", Severity: "medium", Status: "review_required", Title: "SSH-7408", ObservedAt: now.Add(-2 * time.Hour).Format(time.RFC3339), Scope: "local_host", SourceRef: "run:1#0"},
			{ID: "chkrootkit:2:0", Source: "chkrootkit", Class: "compromise_indicator", Severity: "high", Status: "review_required", Title: "chk_syslog", ObservedAt: now.Add(-90 * time.Minute).Format(time.RFC3339), Scope: "local_host", SourceRef: "run:2#0"},
		},
		connections: []ConnectionLog{{
			ID: 42, TS: now.Add(-30 * time.Second).Format(time.RFC3339), LastSeen: now.Add(-20 * time.Second).Format(time.RFC3339),
			ClientIP: "192.168.1.20", RemoteIP: "198.51.100.20", RemotePort: "443", Domain: "malware.example",
			DNSSource: "dnstap", DNSConfidence: "high", DNSObservedAt: now.Add(-40 * time.Second).Format(time.RFC3339), ProcessName: "curl",
		}},
		firewall: []model.FirewallEvent{{
			ID: "fw-1", RemoteIP: "198.51.100.20", RemotePort: "443", ClientIP: "192.168.1.20", Action: "drop", Label: "DROP outbound", LastSeen: now.Add(-10 * time.Second),
		}},
	}
	daemon := fakeSecurityCorrelationSuricata{page: model.SuricataAlertPage{Total: 2, Alerts: []model.SuricataAlert{
		{Timestamp: now, SignatureID: 1001, Signature: "ET MALWARE test", Severity: 1, Action: "allowed", SourceIP: "192.168.1.20", SourcePort: 50000, DestIP: "198.51.100.20", DestPort: 443, Protocol: "TCP"},
		{Timestamp: now, SignatureID: 1002, Signature: "unmatched", Severity: 2, Action: "allowed", SourceIP: "192.168.1.20", DestIP: "203.0.113.77", DestPort: 443, Protocol: "TCP"},
	}}}
	handler := NewSecurityCorrelationsHandler(store, daemon)
	request := httptest.NewRequest("GET", "/api/security/correlations?from="+now.Add(-24*time.Hour).Format(time.RFC3339)+"&to="+now.Add(time.Hour).Format(time.RFC3339), nil)
	response := httptest.NewRecorder()
	handler.List(response, request)
	if response.Code != 200 {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var page model.SecurityCorrelationPage
	if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Correlations) != 2 {
		t.Fatalf("correlations=%d, want 2: %+v", len(page.Correlations), page.Correlations)
	}
	var network, host *model.SecurityCorrelation
	for i := range page.Correlations {
		if page.Correlations[i].Kind == "network_activity" {
			network = &page.Correlations[i]
		}
		if page.Correlations[i].Kind == "host_risk_context" {
			host = &page.Correlations[i]
		}
	}
	if network == nil || network.Confidence != "high" || network.Status != "contained" || len(network.Evidence) < 3 {
		t.Fatalf("unexpected network correlation: %+v", network)
	}
	if host == nil || host.Confidence != "medium" || host.Status != "review_required" || len(host.Evidence) != 2 {
		t.Fatalf("unexpected host correlation: %+v", host)
	}
}

func TestSecurityCorrelationDoesNotPromoteUnmatchedSuricataAlert(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	handler := NewSecurityCorrelationsHandler(fakeSecurityCorrelationStore{}, fakeSecurityCorrelationSuricata{page: model.SuricataAlertPage{Total: 1, Alerts: []model.SuricataAlert{{Timestamp: now, SignatureID: 9, Signature: "single-source", Severity: 1, DestIP: "203.0.113.7"}}}})
	request := httptest.NewRequest("GET", "/api/security/correlations?from="+now.Add(-time.Hour).Format(time.RFC3339)+"&to="+now.Add(time.Hour).Format(time.RFC3339), nil)
	response := httptest.NewRecorder()
	handler.List(response, request)
	var page model.SecurityCorrelationPage
	if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Correlations) != 0 {
		t.Fatalf("single-source alert must not be called correlation: %+v", page.Correlations)
	}
}

func TestSecurityCorrelationRejectsSameIPWithDifferentPort(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	store := fakeSecurityCorrelationStore{connections: []ConnectionLog{{
		ID: 7, LastSeen: now.Format(time.RFC3339), Protocol: "TCP",
		ClientIP: "192.168.1.20", RemoteIP: "198.51.100.20", RemotePort: "8443",
	}}}
	daemon := fakeSecurityCorrelationSuricata{page: model.SuricataAlertPage{Total: 1, Alerts: []model.SuricataAlert{{
		Timestamp: now, SignatureID: 99, Signature: "shared CDN IP", Severity: 2,
		SourceIP: "192.168.1.20", SourcePort: 50000, DestIP: "198.51.100.20", DestPort: 443, Protocol: "TCP",
	}}}}
	handler := NewSecurityCorrelationsHandler(store, daemon)
	request := httptest.NewRequest("GET", "/api/security/correlations?from="+now.Add(-time.Hour).Format(time.RFC3339)+"&to="+now.Add(time.Hour).Format(time.RFC3339), nil)
	response := httptest.NewRecorder()
	handler.List(response, request)
	var page model.SecurityCorrelationPage
	if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Correlations) != 0 {
		t.Fatalf("different remote port must not correlate: %+v", page.Correlations)
	}
}

func TestSecurityCorrelationRejectsSameEndpointWithDifferentProtocol(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	store := fakeSecurityCorrelationStore{connections: []ConnectionLog{{
		ID: 8, LastSeen: now.Format(time.RFC3339), Protocol: "UDP",
		ClientIP: "192.168.1.20", RemoteIP: "198.51.100.20", RemotePort: "443",
	}}}
	daemon := fakeSecurityCorrelationSuricata{page: model.SuricataAlertPage{Total: 1, Alerts: []model.SuricataAlert{{
		Timestamp: now, SignatureID: 101, Signature: "same endpoint different protocol", Severity: 2,
		SourceIP: "192.168.1.20", SourcePort: 50000, DestIP: "198.51.100.20", DestPort: 443, Protocol: "TCP",
	}}}}
	handler := NewSecurityCorrelationsHandler(store, daemon)
	request := httptest.NewRequest("GET", "/api/security/correlations?from="+now.Add(-time.Hour).Format(time.RFC3339)+"&to="+now.Add(time.Hour).Format(time.RFC3339), nil)
	response := httptest.NewRecorder()
	handler.List(response, request)
	var page model.SecurityCorrelationPage
	if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Correlations) != 0 {
		t.Fatalf("different protocol must not correlate: %+v", page.Correlations)
	}
}

func TestSecurityCorrelationPrefersStrongEndpointIdentity(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	store := fakeSecurityCorrelationStore{connections: []ConnectionLog{
		{ID: 1, LastSeen: now.Add(-time.Second).Format(time.RFC3339), Protocol: "TCP", RemoteIP: "198.51.100.20"},
		{ID: 2, LastSeen: now.Add(-30 * time.Second).Format(time.RFC3339), Protocol: "TCP", ClientIP: "192.168.1.20", RemoteIP: "198.51.100.20", RemotePort: "443", Domain: "exact.example", DNSSource: "dnstap", DNSConfidence: "high"},
	}}
	daemon := fakeSecurityCorrelationSuricata{page: model.SuricataAlertPage{Total: 1, Alerts: []model.SuricataAlert{{
		Timestamp: now, SignatureID: 100, Signature: "exact endpoint", Severity: 1,
		SourceIP: "192.168.1.20", SourcePort: 51000, DestIP: "198.51.100.20", DestPort: 443, Protocol: "TCP",
	}}}}
	handler := NewSecurityCorrelationsHandler(store, daemon)
	request := httptest.NewRequest("GET", "/api/security/correlations?from="+now.Add(-time.Hour).Format(time.RFC3339)+"&to="+now.Add(time.Hour).Format(time.RFC3339), nil)
	response := httptest.NewRecorder()
	handler.List(response, request)
	var page model.SecurityCorrelationPage
	if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Correlations) != 1 {
		t.Fatalf("correlations=%d: %+v", len(page.Correlations), page.Correlations)
	}
	found := false
	for _, evidence := range page.Correlations[0].Evidence {
		if evidence.SourceRef == "connection:2" {
			found = true
		}
		if evidence.SourceRef == "connection:1" {
			t.Fatalf("weak endpoint won over exact endpoint: %+v", page.Correlations[0])
		}
	}
	if !found {
		t.Fatalf("exact endpoint evidence missing: %+v", page.Correlations[0])
	}
}

func TestSecurityCorrelationAddsTetragonRuntimeEvidenceWithoutCreatingSingleSourceCorrelation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	store := fakeSecurityCorrelationStore{connections: []ConnectionLog{{
		ID: 55, LastSeen: now.Add(-20 * time.Second).Format(time.RFC3339), Protocol: "TCP",
		ClientIP: "192.168.1.20", RemoteIP: "198.51.100.55", RemotePort: "443", ProcessName: "curl",
	}}}
	daemon := fakeSecurityCorrelationSuricata{
		page: model.SuricataAlertPage{Total: 1, Alerts: []model.SuricataAlert{{
			Timestamp: now, SignatureID: 5001, Signature: "runtime-linked", Severity: 2,
			SourceIP: "192.168.1.20", SourcePort: 51000, DestIP: "198.51.100.55", DestPort: 443, Protocol: "TCP",
		}}},
		tetragon: model.TetragonEventPage{Events: []model.TetragonEvent{{
			Timestamp: now.Add(-30 * time.Second).Format(time.RFC3339), EventType: "process_exec", Process: "/usr/bin/curl", PID: 777,
		}}},
	}
	handler := NewSecurityCorrelationsHandler(store, daemon)
	request := httptest.NewRequest("GET", "/api/security/correlations?from="+now.Add(-time.Hour).Format(time.RFC3339)+"&to="+now.Add(time.Hour).Format(time.RFC3339), nil)
	response := httptest.NewRecorder()
	handler.List(response, request)
	var page model.SecurityCorrelationPage
	if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Correlations) != 1 {
		t.Fatalf("correlations=%d: %+v", len(page.Correlations), page.Correlations)
	}
	correlation := page.Correlations[0]
	if correlation.Confidence != "high" {
		t.Fatalf("confidence=%q, want high with exact runtime process evidence", correlation.Confidence)
	}
	found := false
	for _, evidence := range correlation.Evidence {
		if evidence.Source == "tetragon" && evidence.Type == "runtime_event" {
			found = true
		}
	}
	if !found {
		t.Fatalf("Tetragon runtime evidence missing: %+v", correlation)
	}
}

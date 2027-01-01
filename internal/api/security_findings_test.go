package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/secentral/secentral/internal/model"
)

type fakeSecurityFindingStore struct {
	findings []model.SecurityFinding
	err      error
}

func (f fakeSecurityFindingStore) ListSecurityFindings(model.SecurityFindingQuery) ([]model.SecurityFinding, bool, error) {
	return append([]model.SecurityFinding(nil), f.findings...), false, f.err
}

type fakeSecurityFindingSuricata struct {
	page model.SuricataAlertPage
	err  error
}

func (f fakeSecurityFindingSuricata) GetSuricataAlerts(context.Context, model.SuricataAlertQuery) (model.SuricataAlertPage, error) {
	return f.page, f.err
}

func TestSecurityFindingsMergesScannerAndSuricataWithoutCorrelation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	handler := NewSecurityFindingsHandler(
		fakeSecurityFindingStore{findings: []model.SecurityFinding{{
			ID: "lynis:1:0", Source: "lynis", Class: "posture", Severity: "medium", Status: "review_required",
			Title: "SSH-7408", ObservedAt: now.Add(-time.Minute).Format(time.RFC3339), Scope: "local_host", SourceRef: "run:1#0",
		}}},
		fakeSecurityFindingSuricata{page: model.SuricataAlertPage{Total: 1, Alerts: []model.SuricataAlert{{
			Timestamp: now, SignatureID: 2100498, Signature: "ET MALWARE test", Category: "A Network Trojan was detected",
			Severity: 1, Action: "blocked", SourceIP: "192.0.2.10", SourcePort: 51515, DestIP: "198.51.100.20", DestPort: 443, Protocol: "TCP",
		}}}},
	)

	request := httptest.NewRequest("GET", "/api/security/findings?from="+now.Add(-time.Hour).Format(time.RFC3339)+"&to="+now.Add(time.Hour).Format(time.RFC3339)+"&limit=20", nil)
	response := httptest.NewRecorder()
	handler.List(response, request)
	if response.Code != 200 {
		t.Fatalf("status = %d body=%s", response.Code, response.Body.String())
	}
	var page model.SecurityFindingPage
	if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(page.Findings))
	}
	if page.Findings[0].Source != "suricata" || page.Findings[0].Class != "network_alert" || page.Findings[0].Severity != "high" || page.Findings[0].Status != "blocked" {
		t.Fatalf("unexpected Suricata normalization: %+v", page.Findings[0])
	}
	if page.Findings[1].ID != "lynis:1:0" {
		t.Fatalf("scanner provenance was not preserved: %+v", page.Findings[1])
	}
}

func TestSecurityFindingsExplicitSuricataFailsWhenDaemonUnavailable(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	handler := NewSecurityFindingsHandler(fakeSecurityFindingStore{}, nil)
	request := httptest.NewRequest("GET", "/api/security/findings?source=suricata&from="+now.Add(-time.Hour).Format(time.RFC3339)+"&to="+now.Add(time.Hour).Format(time.RFC3339), nil)
	response := httptest.NewRecorder()
	handler.List(response, request)
	if response.Code != 503 {
		t.Fatalf("status = %d, want 503; body=%s", response.Code, response.Body.String())
	}
}

func TestSecurityFindingsAllSourcesDegradesWhenSuricataUnavailable(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	handler := NewSecurityFindingsHandler(fakeSecurityFindingStore{findings: []model.SecurityFinding{{
		ID: "lynis:1:0", Source: "lynis", Class: "posture", Severity: "medium", Status: "review_required",
		Title: "SSH-7408", ObservedAt: now.Format(time.RFC3339), Scope: "local_host", SourceRef: "run:1#0",
	}}}, nil)
	request := httptest.NewRequest("GET", "/api/security/findings?from="+now.Add(-time.Hour).Format(time.RFC3339)+"&to="+now.Add(time.Hour).Format(time.RFC3339), nil)
	response := httptest.NewRecorder()
	handler.List(response, request)
	if response.Code != 200 {
		t.Fatalf("status = %d body=%s", response.Code, response.Body.String())
	}
	var page model.SecurityFindingPage
	if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Findings) != 1 || page.SourceErrors["suricata"] == "" {
		t.Fatalf("unexpected degraded page: %+v", page)
	}
}

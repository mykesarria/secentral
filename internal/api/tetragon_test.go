package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/secentral/secentral/internal/model"
)

type fakeTetragonAuditDaemon struct{}

func (fakeTetragonAuditDaemon) GetTetragonOverview(context.Context) (model.TetragonOverview, error) {
	return model.TetragonOverview{}, nil
}

func (fakeTetragonAuditDaemon) GetTetragonEvents(context.Context, model.TetragonEventQuery) (model.TetragonEventPage, error) {
	return model.TetragonEventPage{}, nil
}

func (fakeTetragonAuditDaemon) RunTetragonProbe(context.Context, model.TetragonProbeRequest) (model.TetragonProbeResult, error) {
	return model.TetragonProbeResult{}, nil
}

func (fakeTetragonAuditDaemon) UpdateTetragonPolicy(_ context.Context, request model.TetragonPolicyUpdateRequest) (model.TetragonPolicyUpdateResult, error) {
	return model.TetragonPolicyUpdateResult{Policy: model.TetragonPolicyStatus{ID: request.ID, Enabled: request.Enabled}, Restarted: true}, nil
}

func TestParseTetragonEventQueryAcceptsBoundedValues(t *testing.T) {
	request := httptest.NewRequest("GET", "/api/tetragon/events?minutes=120&limit=50&category=ebpf", nil)
	query, err := parseTetragonEventQuery(request)
	if err != nil {
		t.Fatalf("parse query: %v", err)
	}
	if query.SinceMinutes != 120 || query.Limit != 50 || query.Category != "ebpf" {
		t.Fatalf("query = %+v", query)
	}
}

func TestParseTetragonEventQueryRejectsUnexpectedCategory(t *testing.T) {
	request := httptest.NewRequest("GET", "/api/tetragon/events?category=all-events", nil)
	if _, err := parseTetragonEventQuery(request); err == nil {
		t.Fatal("expected invalid event category to be rejected")
	}
}

func TestTetragonPolicyAllowlistRejectsUnknownAndEnforcementIDs(t *testing.T) {
	for _, id := range []string{"deny-unknown-bpf", "../custom.yaml", "custom"} {
		if tetragonManagedPolicyIDAllowed(id) {
			t.Fatalf("policy id %q must not be writable through the S7 API", id)
		}
	}
	for _, id := range []string{"observe-sensitive-paths", "observe-privilege-change"} {
		if !tetragonManagedPolicyIDAllowed(id) {
			t.Fatalf("policy id %q must be allowed", id)
		}
	}
}

func TestTetragonMutationsAreRecordedInAdministrativeAudit(t *testing.T) {
	audit := &recordingSecurityAuditStore{}
	handler := NewTetragonHandler(fakeTetragonAuditDaemon{}, audit)

	probeRecorder := httptest.NewRecorder()
	probeRequest := httptest.NewRequest(http.MethodPost, "/api/tetragon/probe", strings.NewReader(`{"runtime":true}`))
	handler.Probe(probeRecorder, probeRequest)
	if probeRecorder.Code != http.StatusOK {
		t.Fatalf("probe status=%d body=%s", probeRecorder.Code, probeRecorder.Body.String())
	}

	policyRecorder := httptest.NewRecorder()
	policyRequest := httptest.NewRequest(http.MethodPut, "/api/tetragon/policies/observe-sensitive-paths", strings.NewReader(`{"enabled":true}`))
	policyRequest.SetPathValue("id", "observe-sensitive-paths")
	handler.UpdatePolicy(policyRecorder, policyRequest)
	if policyRecorder.Code != http.StatusOK {
		t.Fatalf("policy status=%d body=%s", policyRecorder.Code, policyRecorder.Body.String())
	}

	events := audit.snapshot()
	if len(events) != 2 || events[0].Action != "security.tetragon.probe" || events[1].Action != "security.tetragon.policy.update" {
		t.Fatalf("audit events=%+v", events)
	}
}

package requestaudit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDescribeRouteSemanticActions(t *testing.T) {
	tests := []struct {
		method, path, action, targetType, targetID string
	}{
		{http.MethodPatch, "/api/firewall/rules/rule-1", "firewall.rule.state", "firewall", "rule-1"},
		{http.MethodPost, "/api/blocklists/list-1/update", "dns.blocklist.update", "dns", "list-1"},
		{http.MethodDelete, "/api/network/dhcp/reservations/res-1", "network.reservation.delete", "network", "res-1"},
		{http.MethodPut, "/api/ids/config", "ids.config.update", "ids", "suricata"},
	}
	for _, test := range tests {
		action, targetType, targetID := describeRoute(test.method, test.path)
		if action != test.action || targetType != test.targetType || targetID != test.targetID {
			t.Fatalf("%s %s = %q/%q/%q, want %q/%q/%q", test.method, test.path,
				action, targetType, targetID, test.action, test.targetType, test.targetID)
		}
	}
}

func TestCaptureInputUsesAllowlistAndRejectsSecrets(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/firewall/rules", nil)
	request = Begin(request)
	CaptureInput(request, map[string]any{
		"name": "Bloquear SSH", "protocol": "tcp", "dst_port": "22",
		"password": "never-store", "refresh_token": "never-store",
		"unexpected": "never-store",
	})
	snapshot := Current(request.Context())
	if snapshot.Action != "firewall.rule.create" || snapshot.TargetID != "Bloquear SSH" {
		t.Fatalf("unexpected semantic snapshot: %#v", snapshot)
	}
	for _, key := range []string{"password", "refresh_token", "unexpected"} {
		if _, exists := snapshot.Details[key]; exists {
			t.Fatalf("unsafe or non-allowlisted key %q was captured", key)
		}
	}
	if snapshot.Details["dst_port"] != "22" {
		t.Fatalf("expected allowlisted field to be captured: %#v", snapshot.Details)
	}
}

func TestEnrichWithoutAuditContextIsNoop(t *testing.T) {
	Enrich(context.Background(), "id", map[string]any{"name": "ignored"})
}

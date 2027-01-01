package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/secentral/secentral/internal/model"
)

func TestNormalizeTetragonEventRedactsProcessArguments(t *testing.T) {
	event, ok := normalizeTetragonEvent([]byte(`{
  "time":"2026-08-17T12:00:00Z",
  "process_exec":{"process":{"binary":"/usr/bin/curl","arguments":"--password=sensitive-value https://example.test","pid":17,"uid":0}}
}`))
	if !ok {
		t.Fatal("expected a normalized Tetragon event")
	}
	if event.Category != "process" || event.EventType != "process_exec" {
		t.Fatalf("unexpected event classification: %+v", event)
	}
	if strings.Contains(event.Detail, "sensitive-value") {
		t.Fatalf("secret leaked in event detail: %q", event.Detail)
	}
	if !strings.Contains(event.Detail, "[REDACTED]") {
		t.Fatalf("event detail was not redacted: %q", event.Detail)
	}
}

func TestRedactTetragonTextCoversCommonCredentialDelimiters(t *testing.T) {
	value := redactTetragonText("--api-key=top-secret Authorization: Bearer token-value")
	for _, secret := range []string{"top-secret", "token-value"} {
		if strings.Contains(value, secret) {
			t.Fatalf("credential leaked in %q", value)
		}
	}
}

func TestTetragonEventsReadsOnlyCurrentBoundedLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tetragon.log")
	latest := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	contents := strings.Join([]string{
		fmt.Sprintf(`{"time":%q,"process_exec":{"process":{"binary":"/usr/sbin/sshd","pid":11,"uid":0}}}`, latest.Add(-time.Minute).Format(time.RFC3339)),
		fmt.Sprintf(`{"time":%q,"process_exit":{"process":{"binary":"/usr/sbin/sshd","pid":11,"uid":0}}}`, latest.Format(time.RFC3339)),
	}, "\n") + "\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatalf("write log: %v", err)
	}
	previousPath := tetragonEventLogPath
	tetragonEventLogPath = path
	t.Cleanup(func() { tetragonEventLogPath = previousPath })

	page, err := (&Dispatcher{}).tetragonEvents(context.Background(), model.TetragonEventQuery{
		SinceMinutes: 1_440, Limit: 1, Category: "process",
	})
	if err != nil {
		t.Fatalf("read events: %v", err)
	}
	if !page.LogAvailable || page.LogBytes <= 0 {
		t.Fatalf("log state = %+v", page)
	}
	if len(page.Events) != 1 || page.Events[0].EventType != "process_exit" {
		t.Fatalf("events = %+v, want latest event only", page.Events)
	}
}

func TestManagedTetragonPoliciesAreObservationOnly(t *testing.T) {
	if len(tetragonManagedPolicies) != 2 {
		t.Fatalf("managed observability policies = %d, want 2", len(tetragonManagedPolicies))
	}
	for _, policy := range tetragonManagedPolicies {
		if policy.Mode != "observability" {
			t.Fatalf("policy %s mode = %q, want observability", policy.ID, policy.Mode)
		}
		lower := strings.ToLower(policy.Content)
		for _, forbidden := range []string{"matchactions", "sigkill", "override", "signal", "kill", "enforcer"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("policy %s contains enforcement marker %q", policy.ID, forbidden)
			}
		}
		if !strings.Contains(policy.Content, "kind: TracingPolicy") {
			t.Fatalf("policy %s is not a TracingPolicy", policy.ID)
		}
	}
}

func TestTetragonPolicyCatalogContainsOnlyFunctionalControls(t *testing.T) {
	statuses := tetragonPolicyStatuses(false, "inactive")
	if len(statuses) != len(tetragonManagedPolicies) {
		t.Fatalf("policy statuses = %d, want %d functional policies", len(statuses), len(tetragonManagedPolicies))
	}
	for _, status := range statuses {
		if status.Mode != "observability" {
			t.Fatalf("policy %s mode = %q, want observability", status.ID, status.Mode)
		}
	}
}

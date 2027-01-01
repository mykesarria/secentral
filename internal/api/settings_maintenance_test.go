package api

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type maintenanceConfigStore struct {
	retention string
}

func (s *maintenanceConfigStore) GetConfig(key string, dst any) error {
	if key != configRetentionDays {
		return nil
	}
	if target, ok := dst.(*string); ok {
		*target = s.retention
	}
	return nil
}

func (s *maintenanceConfigStore) SetConfig(string, any) error { return nil }

func (s *maintenanceConfigStore) GetAllConfigs() (map[string]string, error) {
	return map[string]string{}, nil
}

func (s *maintenanceConfigStore) SetConfigs(map[string]string) error { return nil }

func TestMaintenancePurgeUsesConfiguredRetentionForFirewallEvents(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "maintenance.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, statement := range []string{
		`CREATE TABLE connection_logs (ts TEXT NOT NULL, last_seen TEXT NOT NULL)`,
		`CREATE TABLE firewall_events (id TEXT PRIMARY KEY, last_seen TEXT NOT NULL)`,
		`CREATE TABLE settings_audit (ts TEXT NOT NULL)`,
		`CREATE TABLE dashboard_metric_samples (ts INTEGER NOT NULL)`,
	} {
		if _, err := db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	for _, event := range []struct {
		id       string
		lastSeen time.Time
	}{
		{id: "expired-firewall-event", lastSeen: now.AddDate(0, 0, -2)},
		{id: "retained-firewall-event", lastSeen: now},
	} {
		if _, err := db.Exec(
			`INSERT INTO firewall_events (id, last_seen) VALUES (?, ?)`,
			event.id,
			event.lastSeen.Format(time.RFC3339Nano),
		); err != nil {
			t.Fatal(err)
		}
	}

	config := &maintenanceConfigStore{retention: "1"}
	handler := NewSettingsHandler(nil, nil, nil, config, db, "", nil, BuildInfo{})
	request := httptest.NewRequest(http.MethodPost, "/api/settings/maintenance/logs-purge", nil)
	request.SetPathValue("action", "logs-purge")
	response := httptest.NewRecorder()

	handler.RunMaintenance(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "1 eventos de firewall") {
		t.Fatalf("purge result does not report firewall event: %s", response.Body.String())
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM firewall_events`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("firewall events after configured one-day purge = %d, want 1", count)
	}
}

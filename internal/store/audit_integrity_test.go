package store

import (
	"testing"
	"time"

	"github.com/secentral/secentral/internal/api"
)

func TestSettingsAuditHashChainDetectsMutation(t *testing.T) {
	db, err := Open(t.TempDir() + "/audit.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, action := range []string{"firewall.rule.create", "firewall.rule.state"} {
		if err := db.RecordSettingsAudit(api.SettingsAuditEvent{
			Timestamp: time.Now().UTC(), RequestID: action, ActorID: "user-1",
			ActorUsername: "admin", Action: action, TargetType: "firewall",
			TargetID: "rule-1", ClientIP: "127.0.0.1", Outcome: "success",
			Details: map[string]any{"status": 200},
		}); err != nil {
			t.Fatal(err)
		}
	}
	integrity, err := db.VerifySettingsAudit()
	if err != nil || !integrity.Verified || integrity.Checked != 2 {
		t.Fatalf("unexpected initial integrity: %#v, err=%v", integrity, err)
	}
	if _, err := db.RawDB().Exec(`UPDATE settings_audit SET target_id='tampered' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	integrity, err = db.VerifySettingsAudit()
	if err != nil || integrity.Verified || integrity.BrokenAt != 1 {
		t.Fatalf("mutation was not detected: %#v, err=%v", integrity, err)
	}
}

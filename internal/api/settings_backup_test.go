package api

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSettingsBackupEncryptionRoundTrip(t *testing.T) {
	plain := []byte("SQLite format 3\x00configuration payload")
	created := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)
	encoded, err := encryptSettingsBackup(plain, "uma-frase-secreta-forte!", created)
	if err != nil {
		t.Fatal(err)
	}
	decrypted, envelope, err := decryptSettingsBackup(encoded, "uma-frase-secreta-forte!")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decrypted, plain) {
		t.Fatalf("decrypted payload differs: %q", decrypted)
	}
	if envelope.CreatedAt != created.Format(time.RFC3339) {
		t.Fatalf("createdAt = %q", envelope.CreatedAt)
	}
}

func TestSettingsBackupRejectsIncorrectPassphrase(t *testing.T) {
	encoded, err := encryptSettingsBackup([]byte("secret"), "frase-correta-forte!", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := decryptSettingsBackup(encoded, "frase-incorreta!"); err == nil {
		t.Fatal("incorrect passphrase was accepted")
	}
}

func TestSettingsBackupRejectsTampering(t *testing.T) {
	encoded, err := encryptSettingsBackup([]byte("secret"), "frase-correta-forte!", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var envelope settingsBackupEnvelope
	if err := json.Unmarshal(encoded, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.Ciphertext[len(envelope.Ciphertext)-1] ^= 0xff
	tampered, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := decryptSettingsBackup(tampered, "frase-correta-forte!"); err == nil {
		t.Fatal("tampered backup was accepted")
	}
}

func TestSettingsBackupRejectsUnknownEnvelopeField(t *testing.T) {
	encoded, err := encryptSettingsBackup([]byte("secret"), "frase-correta-forte!", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	encoded = bytes.Replace(encoded, []byte("\n}"), []byte(",\n  \"unexpected\": true\n}"), 1)
	if _, _, err := decryptSettingsBackup(encoded, "frase-correta-forte!"); err == nil {
		t.Fatal("backup with an unknown envelope field was accepted")
	}
}

func TestSettingsBackupRejectsTrailingJSONDocument(t *testing.T) {
	encoded, err := encryptSettingsBackup([]byte("secret"), "frase-correta-forte!", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	encoded = append(encoded, []byte("\n{}")...)
	if _, _, err := decryptSettingsBackup(encoded, "frase-correta-forte!"); err == nil {
		t.Fatal("backup with a trailing JSON document was accepted")
	}
}

func TestSettingsBackupRejectsInvalidCreationTimestamp(t *testing.T) {
	encoded, err := encryptSettingsBackup([]byte("secret"), "frase-correta-forte!", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var envelope map[string]any
	if err := json.Unmarshal(encoded, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope["createdAt"] = "not-a-timestamp"
	encoded, err = json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := decryptSettingsBackup(encoded, "frase-correta-forte!"); err == nil {
		t.Fatal("backup with an invalid creation timestamp was accepted")
	}
}

func TestValidateRestoredDatabaseRevokesStoredSessions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "restore.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	statements := []string{
		`CREATE TABLE users(id TEXT PRIMARY KEY, role TEXT, status TEXT, auth_version INTEGER, failed_login_attempts INTEGER, locked_until TEXT)`,
		`CREATE TABLE config(key TEXT PRIMARY KEY, value TEXT)`,
		`CREATE TABLE firewall_rules(id TEXT PRIMARY KEY)`,
		`CREATE TABLE nat_rules(id TEXT PRIMARY KEY)`,
		`CREATE TABLE network_interface_profiles(name TEXT PRIMARY KEY)`,
		`INSERT INTO users(id, role, status, auth_version, failed_login_attempts, locked_until) VALUES('admin-1','admin','active',9,4,'2026-08-05T00:00:00Z')`,
	}
	for _, statement := range statements {
		if _, err := db.Exec(statement); err != nil {
			_ = db.Close()
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	if err := validateRestoredDatabase(path, time.Date(2026, 8, 4, 19, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	db, err = sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var version, failures int
	var lockedUntil string
	if err := db.QueryRow(`SELECT auth_version, failed_login_attempts, locked_until FROM users WHERE id='admin-1'`).Scan(&version, &failures, &lockedUntil); err != nil {
		t.Fatal(err)
	}
	if version != 10 || failures != 0 || lockedUntil != "" {
		t.Fatalf("restored security state = version %d, failures %d, locked %q", version, failures, lockedUntil)
	}
}

func TestConfigurationSnapshotExcludesFirewallTelemetry(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "source.db")
	db, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC()
	if _, err := db.Exec(`CREATE TABLE firewall_events (id TEXT PRIMARY KEY, last_seen TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(
		`INSERT INTO firewall_events (id, last_seen) VALUES (?, ?)`,
		"diagnostic-event",
		now.Format(time.RFC3339Nano),
	); err != nil {
		t.Fatal(err)
	}
	handler := NewSettingsHandler(nil, nil, nil, nil, db, databasePath, nil, BuildInfo{})
	snapshot, err := handler.createConfigurationSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(snapshot)

	copyDB, err := sql.Open("sqlite", snapshot)
	if err != nil {
		t.Fatal(err)
	}
	defer copyDB.Close()
	var count int
	if err := copyDB.QueryRow(`SELECT COUNT(*) FROM firewall_events`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("configuration snapshot contains %d firewall events, want 0", count)
	}
}

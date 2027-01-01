package api

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/scrypt"
	_ "modernc.org/sqlite"

	"github.com/secentral/secentral/internal/model"
)

const (
	settingsBackupMagic   = "SECENTRAL-CONFIG-BACKUP"
	settingsBackupVersion = 1
	// Configuration backups deliberately exclude high-volume telemetry. Keep
	// the limit compatible with the Manager's 256 MiB systemd memory ceiling:
	// AES-GCM and JSON/base64 require multiple in-memory representations.
	settingsBackupMaxSize = int64(32 * 1024 * 1024)
	settingsBackupKDFN    = 32768
	settingsBackupKDFR    = 8
	settingsBackupKDFP    = 1
)

type settingsBackupEnvelope struct {
	Magic       string `json:"magic"`
	Version     int    `json:"version"`
	CreatedAt   string `json:"createdAt"`
	Product     string `json:"product"`
	KDF         string `json:"kdf"`
	KDFN        int    `json:"kdfN"`
	KDFR        int    `json:"kdfR"`
	KDFP        int    `json:"kdfP"`
	Salt        []byte `json:"salt"`
	Nonce       []byte `json:"nonce"`
	Ciphertext  []byte `json:"ciphertext"`
	PlainSHA256 string `json:"plainSha256"`
}

type backupPassphraseRequest struct {
	Passphrase string `json:"passphrase"`
}

func validateBackupPassphrase(value string) error {
	if len(value) < 12 || len(value) > 128 {
		return errors.New("backup passphrase must contain between 12 and 128 characters")
	}
	return nil
}

func backupAAD(createdAt string) []byte {
	return []byte(fmt.Sprintf("%s|%d|%s", settingsBackupMagic, settingsBackupVersion, createdAt))
}

func encryptSettingsBackup(plain []byte, passphrase string, createdAt time.Time) ([]byte, error) {
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	key, err := scrypt.Key([]byte(passphrase), salt, settingsBackupKDFN, settingsBackupKDFR, settingsBackupKDFP, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	created := createdAt.UTC().Format(time.RFC3339)
	hash := sha256.Sum256(plain)
	envelope := settingsBackupEnvelope{
		Magic: settingsBackupMagic, Version: settingsBackupVersion,
		CreatedAt: created, Product: "SECENTRAL", KDF: "scrypt",
		KDFN: settingsBackupKDFN, KDFR: settingsBackupKDFR, KDFP: settingsBackupKDFP,
		Salt: salt, Nonce: nonce, PlainSHA256: hex.EncodeToString(hash[:]),
	}
	envelope.Ciphertext = gcm.Seal(nil, nonce, plain, backupAAD(created))
	return json.MarshalIndent(envelope, "", "  ")
}

func decryptSettingsBackup(encoded []byte, passphrase string) ([]byte, settingsBackupEnvelope, error) {
	var envelope settingsBackupEnvelope
	dec := json.NewDecoder(bytes.NewReader(encoded))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&envelope); err != nil {
		return nil, envelope, errors.New("invalid backup format")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, envelope, errors.New("backup must contain exactly one JSON document")
	}
	if envelope.Magic != settingsBackupMagic || envelope.Version != settingsBackupVersion || envelope.Product != "SECENTRAL" {
		return nil, envelope, errors.New("unsupported SECENTRAL backup")
	}
	if _, err := time.Parse(time.RFC3339, envelope.CreatedAt); err != nil {
		return nil, envelope, errors.New("invalid backup creation timestamp")
	}
	plainHash, err := hex.DecodeString(envelope.PlainSHA256)
	if err != nil || len(plainHash) != sha256.Size {
		return nil, envelope, errors.New("invalid backup integrity digest")
	}
	if envelope.KDF != "scrypt" || envelope.KDFN != settingsBackupKDFN || envelope.KDFR != settingsBackupKDFR || envelope.KDFP != settingsBackupKDFP {
		return nil, envelope, errors.New("unsupported backup key derivation parameters")
	}
	if len(envelope.Salt) != 32 || len(envelope.Nonce) == 0 || len(envelope.Ciphertext) == 0 {
		return nil, envelope, errors.New("incomplete backup envelope")
	}
	key, err := scrypt.Key([]byte(passphrase), envelope.Salt, envelope.KDFN, envelope.KDFR, envelope.KDFP, 32)
	if err != nil {
		return nil, envelope, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, envelope, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, envelope, err
	}
	if len(envelope.Nonce) != gcm.NonceSize() {
		return nil, envelope, errors.New("invalid backup nonce")
	}
	plain, err := gcm.Open(nil, envelope.Nonce, envelope.Ciphertext, backupAAD(envelope.CreatedAt))
	if err != nil {
		return nil, envelope, errors.New("incorrect passphrase or corrupted backup")
	}
	if int64(len(plain)) > settingsBackupMaxSize {
		return nil, envelope, errors.New("decrypted backup exceeds the size limit")
	}
	hash := sha256.Sum256(plain)
	if !strings.EqualFold(hex.EncodeToString(hash[:]), envelope.PlainSHA256) {
		return nil, envelope, errors.New("backup integrity verification failed")
	}
	return plain, envelope, nil
}

func sqliteQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func (h *SettingsHandler) createConfigurationSnapshot() (string, error) {
	if h.sqlDB == nil || strings.TrimSpace(h.dbPath) == "" {
		return "", errors.New("database is unavailable")
	}
	directory := filepath.Dir(h.dbPath)
	file, err := os.CreateTemp(directory, ".secentral-config-snapshot-*.db")
	if err != nil {
		return "", err
	}
	path := file.Name()
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	_ = os.Remove(path) // VACUUM INTO requires the destination not to exist.
	_, _ = h.sqlDB.Exec(`PRAGMA wal_checkpoint(PASSIVE)`)
	if _, err := h.sqlDB.Exec("VACUUM INTO " + sqliteQuote(path)); err != nil {
		_ = os.Remove(path)
		return "", fmt.Errorf("create database snapshot: %w", err)
	}
	copyDB, err := sql.Open("sqlite", path+"?_foreign_keys=on")
	if err != nil {
		_ = os.Remove(path)
		return "", err
	}
	closed := false
	defer func() {
		if !closed {
			_ = copyDB.Close()
		}
	}()
	// Configuration backups deliberately omit high-volume telemetry and audit
	// history. User accounts remain included and are protected by encryption.
	for _, table := range []string{"connection_logs", "firewall_events", "dashboard_metric_samples", "settings_audit"} {
		if _, err := copyDB.Exec("DELETE FROM " + table); err != nil && !strings.Contains(strings.ToLower(err.Error()), "no such table") {
			_ = os.Remove(path)
			return "", fmt.Errorf("sanitize backup table %s: %w", table, err)
		}
	}
	if _, err := copyDB.Exec(`VACUUM`); err != nil {
		_ = os.Remove(path)
		return "", fmt.Errorf("compact configuration snapshot: %w", err)
	}
	if err := copyDB.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	closed = true
	return path, nil
}

// BackupStatus reports only metadata. It never exposes backup passphrases or
// server-side copies because exports are streamed directly to the administrator.
func (h *SettingsHandler) BackupStatus(w http.ResponseWriter, r *http.Request) {
	configs, _ := h.configDB.GetAllConfigs()
	writeJSON(w, http.StatusOK, map[string]any{
		"lastBackup":  emptyToNil(configs["last_backup_at"]),
		"lastRestore": emptyToNil(configs["last_restore_at"]),
		"backupSize":  emptyToNil(configs["last_backup_size"]),
	})
}

func emptyToNil(value string) any {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return value
}

// ExportBackup creates a consistent, configuration-only SQLite snapshot and
// wraps it in authenticated AES-256-GCM encryption using an scrypt-derived key.
func (h *SettingsHandler) ExportBackup(w http.ResponseWriter, r *http.Request) {
	release, ok := h.beginExclusiveOperation(w)
	if !ok {
		return
	}
	defer release()
	var request backupPassphraseRequest
	if err := decodeBody(r, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := validateBackupPassphrase(request.Passphrase); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	path, err := h.createConfigurationSnapshot()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create configuration snapshot: "+err.Error())
		return
	}
	defer os.Remove(path)
	plain, err := os.ReadFile(path)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read configuration snapshot")
		return
	}
	if int64(len(plain)) > settingsBackupMaxSize {
		writeError(w, http.StatusRequestEntityTooLarge, "configuration snapshot exceeds the backup limit")
		return
	}
	createdAt := time.Now().UTC()
	encrypted, err := encryptSettingsBackup(plain, request.Passphrase, createdAt)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to encrypt configuration backup")
		return
	}
	filename := "secentral-config-" + createdAt.Format("20060102T150405Z") + ".scbackup"
	w.Header().Set("Content-Type", "application/vnd.secentral.backup+json")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(encrypted)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(encrypted)
	_ = h.configDB.SetConfigs(map[string]string{
		"last_backup_at":   createdAt.Format(time.RFC3339),
		"last_backup_size": humanBytes(int64(len(encrypted))),
	})
	h.recordAudit(r, "backup.export", "backup", filename, map[string]any{"size": len(encrypted), "configurationOnly": true})
}

func humanBytes(value int64) string {
	const unit = int64(1024)
	if value < unit {
		return fmt.Sprintf("%d B", value)
	}
	div, exp := unit, 0
	for n := value / unit; n >= unit && exp < 4; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(value)/float64(div), "KMGTPE"[exp])
}

func validateRestoredDatabase(path string, restoredAt time.Time) error {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=rw&_foreign_keys=on")
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var integrity string
	if err := db.QueryRow(`PRAGMA quick_check`).Scan(&integrity); err != nil || strings.ToLower(integrity) != "ok" {
		if err == nil {
			err = fmt.Errorf("quick_check returned %q", integrity)
		}
		return fmt.Errorf("database integrity check failed: %w", err)
	}
	for _, table := range []string{"users", "config", "firewall_rules", "nat_rules", "network_interface_profiles"} {
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&count); err != nil || count != 1 {
			return fmt.Errorf("required table %q is missing", table)
		}
	}
	var admins int
	if err := db.QueryRow(`SELECT COUNT(*) FROM users WHERE role='admin' AND COALESCE(status,'active')='active'`).Scan(&admins); err != nil || admins < 1 {
		return errors.New("backup does not contain an active administrator")
	}
	var invalidUsers int
	if err := db.QueryRow(`SELECT COUNT(*) FROM users WHERE role NOT IN ('admin','operator','readonly') OR COALESCE(status,'active') NOT IN ('active','suspended','locked')`).Scan(&invalidUsers); err != nil || invalidUsers != 0 {
		return errors.New("backup contains invalid user roles or states")
	}
	// A restored database may contain auth_version values matching tokens that
	// existed when the backup was created. Rotate every token family so neither
	// historical nor current sessions survive a restore operation.
	if _, err := db.Exec(`UPDATE users SET auth_version=COALESCE(auth_version,1)+1, failed_login_attempts=0, locked_until=''`); err != nil {
		return fmt.Errorf("revoke restored sessions: %w", err)
	}
	encodedRestoreTime, _ := json.Marshal(restoredAt.UTC().Format(time.RFC3339))
	if _, err := db.Exec(`INSERT INTO config(key,value) VALUES('last_restore_at',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, string(encodedRestoreTime)); err != nil {
		return fmt.Errorf("record restore metadata: %w", err)
	}
	_, _ = db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return nil
}

// ImportBackup validates the encrypted envelope, database integrity, required
// schema and administrator availability before asking the Net-Daemon to perform
// an atomic replacement with a local rollback copy.
func (h *SettingsHandler) ImportBackup(w http.ResponseWriter, r *http.Request) {
	release, ok := h.beginExclusiveOperation(w)
	if !ok {
		return
	}
	defer release()
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(time.Now().Add(5 * time.Minute))
	defer controller.SetReadDeadline(time.Time{})

	r.Body = http.MaxBytesReader(w, r.Body, settingsBackupMaxSize+8*1024*1024)
	// Keep only small fields in memory; the encrypted file is spooled to disk.
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		writeError(w, http.StatusBadRequest, "invalid backup upload")
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}
	passphrase := r.FormValue("passphrase")
	if err := validateBackupPassphrase(passphrase); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "backup file is required")
		return
	}
	defer file.Close()
	if header.Size <= 0 || header.Size > settingsBackupMaxSize+4*1024*1024 {
		writeError(w, http.StatusRequestEntityTooLarge, "backup file exceeds the size limit")
		return
	}
	encoded, err := io.ReadAll(io.LimitReader(file, settingsBackupMaxSize+4*1024*1024+1))
	if err != nil || int64(len(encoded)) > settingsBackupMaxSize+4*1024*1024 {
		writeError(w, http.StatusRequestEntityTooLarge, "backup file exceeds the size limit")
		return
	}
	plain, envelope, err := decryptSettingsBackup(encoded, passphrase)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if len(plain) < 16 || string(plain[:16]) != "SQLite format 3\x00" {
		writeError(w, http.StatusUnprocessableEntity, "backup payload is not a SQLite database")
		return
	}
	stagePath := h.dbPath + ".restore.pending"
	tmp, err := os.CreateTemp(filepath.Dir(h.dbPath), ".restore-upload-*.db")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to stage restored database")
		return
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		writeError(w, http.StatusInternalServerError, "failed to secure staged database")
		return
	}
	if _, err := tmp.Write(plain); err != nil {
		_ = tmp.Close()
		writeError(w, http.StatusInternalServerError, "failed to write staged database")
		return
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		writeError(w, http.StatusInternalServerError, "failed to synchronize staged database")
		return
	}
	if err := tmp.Close(); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to close staged database")
		return
	}
	restoredAt := time.Now().UTC()
	if err := validateRestoredDatabase(tmpPath, restoredAt); err != nil {
		writeError(w, http.StatusUnprocessableEntity, "backup validation failed: "+err.Error())
		return
	}
	data, err := os.ReadFile(tmpPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to finalize staged database")
		return
	}
	hash := sha256.Sum256(data)
	if err := os.Remove(stagePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		writeError(w, http.StatusInternalServerError, "failed to replace previous restore staging file")
		return
	}
	if err := os.Rename(tmpPath, stagePath); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to install staged database")
		return
	}
	if directory, err := os.Open(filepath.Dir(stagePath)); err == nil {
		_ = directory.Sync()
		_ = directory.Close()
	}
	result, err := h.daemon.RestoreDatabase(r.Context(), model.DatabaseRestoreRequest{
		StagedPath: stagePath, ExpectedSHA256: hex.EncodeToString(hash[:]),
	})
	if err != nil {
		_ = os.Remove(stagePath)
		writeError(w, http.StatusBadGateway, "restore scheduling failed: "+err.Error())
		return
	}
	h.recordAudit(r, "backup.import", "backup", header.Filename, map[string]any{
		"backupCreatedAt": envelope.CreatedAt, "size": len(encoded), "deferred": result.Deferred,
	})
	writeJSON(w, http.StatusAccepted, result)
}

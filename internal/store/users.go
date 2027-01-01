// Authentication and Settings user persistence.
package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/secentral/secentral/internal/api"
	"github.com/secentral/secentral/internal/auth"
	"github.com/secentral/secentral/internal/model"
)

func (s *DB) FindByUsername(username string) (*api.User, error) {
	return s.FindUserByUsername(username)
}

// ── Users ─────────────────────────────────────────────────────

func (s *DB) FindUserByUsername(username string) (*api.User, error) {
	row := s.db.QueryRow(
		`SELECT id, username, password_hash, role, COALESCE(status,'active'),
		        COALESCE(auth_version,1), COALESCE(failed_login_attempts,0),
		        COALESCE(locked_until,''), COALESCE(must_change_password,0)
		 FROM users WHERE username=?`, strings.ToLower(strings.TrimSpace(username)))
	var u api.User
	var role string
	var mustChange int
	err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &role, &u.Status, &u.AuthVersion, &u.FailedLoginAttempts, &u.LockedUntil, &mustChange)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	u.Role = auth.Role(role)
	u.MustChangePassword = mustChange != 0
	return &u, nil
}

func (s *DB) FindUserByID(id string) (*api.User, error) {
	row := s.db.QueryRow(
		`SELECT id, username, password_hash, role, COALESCE(status,'active'),
		        COALESCE(auth_version,1), COALESCE(failed_login_attempts,0),
		        COALESCE(locked_until,''), COALESCE(must_change_password,0)
		 FROM users WHERE id=?`, id)
	var u api.User
	var role string
	var mustChange int
	if err := row.Scan(&u.ID, &u.Username, &u.PasswordHash, &role, &u.Status, &u.AuthVersion, &u.FailedLoginAttempts, &u.LockedUntil, &mustChange); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	u.Role = auth.Role(role)
	u.MustChangePassword = mustChange != 0
	return &u, nil
}

func (s *DB) RecordUserLogin(id, ip string, at time.Time) error {
	_, err := s.db.Exec(`UPDATE users SET last_login=?, last_ip=? WHERE id=?`,
		at.UTC().Format(time.RFC3339), strings.TrimSpace(ip), id)
	return err
}

func (s *DB) CreateUser(id, username, hash string, role auth.Role) error {
	_, err := s.db.Exec(
		`INSERT INTO users(id,username,password_hash,role,created_at,status,email,must_change_password) VALUES(?,?,?,?,?,?,?,1)`,
		id, username, hash, string(role), time.Now().Format(time.RFC3339), "active", "")
	return err
}

func (s *DB) CreateSettingsUser(id, username, hash string, role auth.Role, email string) error {
	_, err := s.db.Exec(
		`INSERT INTO users(id,username,password_hash,role,created_at,status,email,auth_version,must_change_password)
		 VALUES(?,?,?,?,?,?,?,1,1)`,
		id, username, hash, string(role), time.Now().UTC().Format(time.RFC3339), "active", email)
	return err
}

func (s *DB) ListUsers() ([]api.SettingsUser, error) {
	rows, err := s.db.Query(
		`SELECT id, username, role, COALESCE(email,''), COALESCE(status,'active'),
		        COALESCE(last_login,'nunca'), COALESCE(last_ip,''), created_at
		 FROM users ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var users []api.SettingsUser
	for rows.Next() {
		var u api.SettingsUser
		if err := rows.Scan(&u.ID, &u.Username, &u.Role, &u.Email,
			&u.Status, &u.LastAccess, &u.LastIP, &u.CreatedAt); err != nil {
			return nil, err
		}
		if u.LastIP == "" {
			u.LastIP = "—"
		}
		users = append(users, u)
	}
	if users == nil {
		users = []api.SettingsUser{}
	}
	return users, rows.Err()
}

func (s *DB) UpdateUser(id string, username string, role auth.Role, email string) error {
	res, err := s.db.Exec(
		`UPDATE users
		 SET username=?, role=?, email=?,
		     auth_version=auth_version + CASE WHEN username<>? OR role<>? THEN 1 ELSE 0 END
		 WHERE id=?
		   AND NOT (
			role='admin' AND status='active' AND ?<>'admin'
			AND (SELECT COUNT(*) FROM users WHERE role='admin' AND status='active') <= 1
		   )`,
		username, string(role), email, username, string(role), id, string(role))
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		var currentRole, currentStatus string
		if err := s.db.QueryRow(`SELECT role, status FROM users WHERE id=?`, id).Scan(&currentRole, &currentStatus); err != nil {
			if err == sql.ErrNoRows {
				return fmt.Errorf("user %s not found", id)
			}
			return err
		}
		if currentRole == string(auth.RoleAdmin) && currentStatus == "active" && role != auth.RoleAdmin {
			return model.ErrLastActiveAdministrator
		}
	}
	return nil
}

func (s *DB) SetUserStatus(id string, status string) error {
	query := `UPDATE users
		SET status=?, auth_version=auth_version+1
		WHERE id=? AND status<>?
		  AND NOT (
			role='admin' AND status='active' AND ?<>'active'
			AND (SELECT COUNT(*) FROM users WHERE role='admin' AND status='active') <= 1
		  )`
	args := []any{status, id, status, status}
	if status == "active" {
		query = `UPDATE users
			SET status=?, auth_version=auth_version+1, failed_login_attempts=0, locked_until=''
			WHERE id=? AND status<>?`
		args = []any{status, id, status}
	}
	res, err := s.db.Exec(query, args...)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		var currentRole, currentStatus string
		if err := s.db.QueryRow(`SELECT role, status FROM users WHERE id=?`, id).Scan(&currentRole, &currentStatus); err != nil {
			if err == sql.ErrNoRows {
				return fmt.Errorf("user %s not found", id)
			}
			return err
		}
		if currentRole == string(auth.RoleAdmin) && currentStatus == "active" && status != "active" {
			return model.ErrLastActiveAdministrator
		}
	}
	return nil
}

func (s *DB) RecordLoginFailure(id string, at time.Time) (time.Time, int, error) {
	now := at.UTC()
	lock1m := now.Add(time.Minute).Format(time.RFC3339)
	lock5m := now.Add(5 * time.Minute).Format(time.RFC3339)
	lock15m := now.Add(15 * time.Minute).Format(time.RFC3339)
	lock30m := now.Add(30 * time.Minute).Format(time.RFC3339)
	lock60m := now.Add(60 * time.Minute).Format(time.RFC3339)
	var attempts int
	var lockedUntil string
	err := s.db.QueryRow(`UPDATE users
		SET failed_login_attempts=COALESCE(failed_login_attempts,0)+1,
		    locked_until=CASE
		      WHEN COALESCE(failed_login_attempts,0)+1 >= 12 THEN ?
		      WHEN COALESCE(failed_login_attempts,0)+1 >= 10 THEN ?
		      WHEN COALESCE(failed_login_attempts,0)+1 >= 8 THEN ?
		      WHEN COALESCE(failed_login_attempts,0)+1 >= 6 THEN ?
		      WHEN COALESCE(failed_login_attempts,0)+1 >= 5 THEN ?
		      ELSE ''
		    END
		WHERE id=?
		RETURNING failed_login_attempts, locked_until`,
		lock60m, lock30m, lock15m, lock5m, lock1m, id).Scan(&attempts, &lockedUntil)
	if err != nil {
		return time.Time{}, 0, err
	}
	if lockedUntil == "" {
		return time.Time{}, attempts, nil
	}
	lockedAt, err := time.Parse(time.RFC3339, lockedUntil)
	if err != nil {
		return time.Time{}, attempts, fmt.Errorf("parse generated account lock: %w", err)
	}
	return lockedAt, attempts, nil
}

func (s *DB) ClearLoginFailures(id string) error {
	_, err := s.db.Exec(`UPDATE users SET failed_login_attempts=0, locked_until='' WHERE id=?`, id)
	return err
}

func refreshSessionHash(tokenID string) string {
	digest := sha256.Sum256([]byte(strings.TrimSpace(tokenID)))
	return hex.EncodeToString(digest[:])
}

func (s *DB) CreateRefreshSession(userID string, authVersion int, tokenID string, expiresAt time.Time) error {
	if strings.TrimSpace(tokenID) == "" || authVersion < 1 || expiresAt.IsZero() {
		return fmt.Errorf("invalid refresh session")
	}
	now := time.Now().UTC()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM auth_refresh_sessions WHERE expires_at<=?`, now.Format(time.RFC3339Nano)); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO auth_refresh_sessions(token_hash,user_id,auth_version,expires_at,created_at,last_activity) VALUES(?,?,?,?,?,?)`,
		refreshSessionHash(tokenID), userID, authVersion, expiresAt.UTC().Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano)); err != nil {
		return err
	}
	return tx.Commit()
}

func refreshSessionActivityExpired(raw string, now time.Time, idleTTL time.Duration) bool {
	lastActivity, err := time.Parse(time.RFC3339Nano, raw)
	return err != nil || idleTTL <= 0 || !lastActivity.Add(idleTTL).After(now)
}

func (s *DB) TouchRefreshSession(userID string, authVersion int, tokenID string, idleTTL time.Duration) (api.RefreshSessionResult, error) {
	now := time.Now().UTC()
	tx, err := s.db.Begin()
	if err != nil {
		return api.RefreshSessionNotActive, err
	}
	defer tx.Rollback()
	var lastActivity string
	err = tx.QueryRow(`SELECT last_activity FROM auth_refresh_sessions
		WHERE token_hash=? AND user_id=? AND auth_version=? AND expires_at>?`,
		refreshSessionHash(tokenID), userID, authVersion, now.Format(time.RFC3339Nano)).Scan(&lastActivity)
	if errors.Is(err, sql.ErrNoRows) {
		return api.RefreshSessionNotActive, nil
	}
	if err != nil {
		return api.RefreshSessionNotActive, err
	}
	if refreshSessionActivityExpired(lastActivity, now, idleTTL) {
		if _, err := tx.Exec(`DELETE FROM auth_refresh_sessions WHERE token_hash=?`, refreshSessionHash(tokenID)); err != nil {
			return api.RefreshSessionNotActive, err
		}
		if err := tx.Commit(); err != nil {
			return api.RefreshSessionNotActive, err
		}
		return api.RefreshSessionIdleExpired, nil
	}
	if _, err := tx.Exec(`UPDATE auth_refresh_sessions SET last_activity=? WHERE token_hash=?`,
		now.Format(time.RFC3339Nano), refreshSessionHash(tokenID)); err != nil {
		return api.RefreshSessionNotActive, err
	}
	if err := tx.Commit(); err != nil {
		return api.RefreshSessionNotActive, err
	}
	return api.RefreshSessionActive, nil
}

func (s *DB) RotateRefreshSession(userID string, authVersion int, oldTokenID, newTokenID string, newExpiresAt time.Time, idleTTL time.Duration) (api.RefreshSessionResult, error) {
	now := time.Now().UTC()
	tx, err := s.db.Begin()
	if err != nil {
		return api.RefreshSessionNotActive, err
	}
	defer tx.Rollback()
	var lastActivity string
	err = tx.QueryRow(`SELECT last_activity FROM auth_refresh_sessions
		WHERE token_hash=? AND user_id=? AND auth_version=? AND expires_at>?`,
		refreshSessionHash(oldTokenID), userID, authVersion, now.Format(time.RFC3339Nano)).Scan(&lastActivity)
	if errors.Is(err, sql.ErrNoRows) {
		return api.RefreshSessionNotActive, nil
	}
	if err != nil {
		return api.RefreshSessionNotActive, err
	}
	if refreshSessionActivityExpired(lastActivity, now, idleTTL) {
		if _, err := tx.Exec(`DELETE FROM auth_refresh_sessions WHERE token_hash=?`, refreshSessionHash(oldTokenID)); err != nil {
			return api.RefreshSessionNotActive, err
		}
		if err := tx.Commit(); err != nil {
			return api.RefreshSessionNotActive, err
		}
		return api.RefreshSessionIdleExpired, nil
	}
	res, err := tx.Exec(`DELETE FROM auth_refresh_sessions WHERE token_hash=? AND user_id=? AND auth_version=? AND expires_at>?`,
		refreshSessionHash(oldTokenID), userID, authVersion, now.Format(time.RFC3339Nano))
	if err != nil {
		return api.RefreshSessionNotActive, err
	}
	rows, err := res.RowsAffected()
	if err != nil || rows != 1 {
		return api.RefreshSessionNotActive, err
	}
	if _, err := tx.Exec(`INSERT INTO auth_refresh_sessions(token_hash,user_id,auth_version,expires_at,created_at,last_activity) VALUES(?,?,?,?,?,?)`,
		refreshSessionHash(newTokenID), userID, authVersion, newExpiresAt.UTC().Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano)); err != nil {
		return api.RefreshSessionNotActive, err
	}
	if err := tx.Commit(); err != nil {
		return api.RefreshSessionNotActive, err
	}
	return api.RefreshSessionActive, nil
}

func (s *DB) RevokeUserSessions(id string, expectedAuthVersion int) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE users SET auth_version=auth_version+1 WHERE id=? AND auth_version=?`, id, expectedAuthVersion)
	if err != nil {
		return false, err
	}
	rows, err := res.RowsAffected()
	if err != nil || rows == 0 {
		return false, err
	}
	if _, err := tx.Exec(`DELETE FROM auth_refresh_sessions WHERE user_id=?`, id); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *DB) RecordSettingsAudit(event api.SettingsAuditEvent) error {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}
	if event.Outcome == "" {
		event.Outcome = "success"
	}
	details, err := json.Marshal(event.Details)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_ = tx.QueryRow(`SELECT event_hash FROM settings_audit WHERE event_hash<>'' ORDER BY id DESC LIMIT 1`).Scan(&event.PreviousHash)
	event.EventHash = settingsAuditHash(event, string(details))
	_, err = tx.Exec(`INSERT INTO settings_audit
		(ts,request_id,actor_id,actor_username,action,target_type,target_id,client_ip,outcome,previous_hash,event_hash,details)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		event.Timestamp.UTC().Format(time.RFC3339Nano), event.RequestID, event.ActorID, event.ActorUsername,
		event.Action, event.TargetType, event.TargetID, event.ClientIP, event.Outcome,
		event.PreviousHash, event.EventHash, string(details))
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// Any append changes the chain. Force the next successful verification to
	// read the persisted rows again instead of extending an old success cache.
	s.auditIntegrityCachedAt = time.Time{}
	s.auditIntegrityCached = api.SettingsAuditIntegrity{}
	return nil
}

func (s *DB) ListSettingsAudit(since time.Time, limit int) ([]api.SettingsAuditEvent, error) {
	if limit < 1 {
		limit = 200
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := s.db.Query(`SELECT id, ts, request_id, actor_id, actor_username, action,
		target_type, target_id, client_ip, outcome, previous_hash, event_hash, details
		FROM settings_audit WHERE ts >= ? ORDER BY id DESC LIMIT ?`,
		since.UTC().Format(time.RFC3339), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	events := make([]api.SettingsAuditEvent, 0, limit)
	for rows.Next() {
		var event api.SettingsAuditEvent
		var timestamp, details string
		if err := rows.Scan(&event.ID, &timestamp, &event.RequestID, &event.ActorID, &event.ActorUsername,
			&event.Action, &event.TargetType, &event.TargetID, &event.ClientIP, &event.Outcome,
			&event.PreviousHash, &event.EventHash, &details); err != nil {
			return nil, err
		}
		event.Timestamp, _ = time.Parse(time.RFC3339, timestamp)
		if event.Timestamp.IsZero() {
			event.Timestamp, _ = time.Parse(time.RFC3339Nano, timestamp)
		}
		if err := json.Unmarshal([]byte(details), &event.Details); err != nil {
			event.Details = map[string]any{"raw": details}
		}
		events = append(events, event)
	}
	return events, rows.Err()
}

func settingsAuditHash(event api.SettingsAuditEvent, details string) string {
	payload, _ := json.Marshal(struct {
		PreviousHash, Timestamp, RequestID, ActorID, ActorUsername string
		Action, TargetType, TargetID, ClientIP, Outcome, Details   string
	}{
		event.PreviousHash, event.Timestamp.UTC().Format(time.RFC3339Nano), event.RequestID,
		event.ActorID, event.ActorUsername, event.Action, event.TargetType, event.TargetID,
		event.ClientIP, event.Outcome, details,
	})
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:])
}

const settingsAuditIntegrityCacheTTL = 30 * time.Second

func (s *DB) VerifySettingsAudit() (api.SettingsAuditIntegrity, error) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	// A successful integrity result must always be recomputed. Returning a
	// cached "verified" value could hide an in-place mutation performed after
	// the previous check (including administrative/offline SQLite changes). A
	// recently detected failure may be cached briefly because that is fail-safe:
	// it can only keep reporting a problem, never mask one.
	if !s.auditIntegrityCachedAt.IsZero() &&
		time.Since(s.auditIntegrityCachedAt) < settingsAuditIntegrityCacheTTL &&
		!s.auditIntegrityCached.Verified {
		return s.auditIntegrityCached, nil
	}
	rows, err := s.db.Query(`SELECT id, ts, request_id, actor_id, actor_username, action,
		target_type, target_id, client_ip, outcome, previous_hash, event_hash, details
		FROM settings_audit WHERE event_hash<>'' ORDER BY id ASC`)
	if err != nil {
		return api.SettingsAuditIntegrity{}, err
	}
	defer rows.Close()
	integrity := api.SettingsAuditIntegrity{Verified: true}
	expectedPrevious := ""
	first := true
	for rows.Next() {
		var event api.SettingsAuditEvent
		var timestamp, details string
		if err := rows.Scan(&event.ID, &timestamp, &event.RequestID, &event.ActorID, &event.ActorUsername,
			&event.Action, &event.TargetType, &event.TargetID, &event.ClientIP, &event.Outcome,
			&event.PreviousHash, &event.EventHash, &details); err != nil {
			return api.SettingsAuditIntegrity{}, err
		}
		event.Timestamp, _ = time.Parse(time.RFC3339Nano, timestamp)
		if event.Timestamp.IsZero() {
			event.Timestamp, _ = time.Parse(time.RFC3339, timestamp)
		}
		integrity.Checked++
		// Retention removes only an oldest contiguous prefix. The first retained
		// event therefore carries the anchor hash of the expired prefix.
		if first {
			expectedPrevious = event.PreviousHash
			first = false
		}
		if event.PreviousHash != expectedPrevious || settingsAuditHash(event, details) != event.EventHash {
			integrity.Verified = false
			integrity.BrokenAt = event.ID
			s.auditIntegrityCached = integrity
			s.auditIntegrityCachedAt = time.Now()
			return integrity, nil
		}
		expectedPrevious = event.EventHash
	}
	if err := rows.Err(); err != nil {
		return api.SettingsAuditIntegrity{}, err
	}
	s.auditIntegrityCached = integrity
	s.auditIntegrityCachedAt = time.Now()
	return integrity, nil
}

func (s *DB) InvalidateSettingsAuditIntegrityCache() {
	s.auditMu.Lock()
	s.auditIntegrityCachedAt = time.Time{}
	s.auditIntegrityCached = api.SettingsAuditIntegrity{}
	s.auditMu.Unlock()
}

func (s *DB) DeleteOldSettingsAudit(retentionDays int) error {
	if retentionDays < 1 {
		retentionDays = 90
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -retentionDays).Format(time.RFC3339)
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	if _, err := s.db.Exec(`DELETE FROM settings_audit WHERE ts < ?`, cutoff); err != nil {
		return err
	}
	s.auditIntegrityCachedAt = time.Time{}
	s.auditIntegrityCached = api.SettingsAuditIntegrity{}
	return nil
}

func (s *DB) updateUserPassword(id, hash string, mustChange bool) error {
	required := 0
	if mustChange {
		required = 1
	}
	res, err := s.db.Exec(`UPDATE users SET password_hash=?, password_changed_at=?, auth_version=auth_version+1, failed_login_attempts=0, locked_until='', must_change_password=? WHERE id=?`,
		hash, time.Now().UTC().Format(time.RFC3339), required, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("user %s not found", id)
	}
	return nil
}

// UpdateUserPassword is used when the account owner changes their own password.
func (s *DB) UpdateUserPassword(id, hash string) error {
	return s.updateUserPassword(id, hash, false)
}

// ResetUserPassword is an administrative reset. The supplied password is
// temporary, all existing sessions are revoked and the user must replace it.
func (s *DB) ResetUserPassword(id, hash string) error {
	return s.updateUserPassword(id, hash, true)
}

func (s *DB) CountActiveAdmins(excludeID string) (int, error) {
	var count int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM users WHERE role='admin' AND status='active' AND id<>?`, excludeID).Scan(&count)
	return count, err
}

func (s *DB) DeleteUser(id string) error {
	res, err := s.db.Exec(
		`DELETE FROM users
		 WHERE id=?
		   AND NOT (
			role='admin' AND status='active'
			AND (SELECT COUNT(*) FROM users WHERE role='admin' AND status='active') <= 1
		   )`,
		id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		var currentRole, currentStatus string
		if err := s.db.QueryRow(`SELECT role, status FROM users WHERE id=?`, id).Scan(&currentRole, &currentStatus); err != nil {
			if err == sql.ErrNoRows {
				return fmt.Errorf("user %s not found", id)
			}
			return err
		}
		if currentRole == string(auth.RoleAdmin) && currentStatus == "active" {
			return model.ErrLastActiveAdministrator
		}
	}
	return nil
}

// ── Config key-value ──────────────────────────────────────────

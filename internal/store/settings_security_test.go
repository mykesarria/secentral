package store

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/secentral/secentral/internal/api"
	"github.com/secentral/secentral/internal/auth"
)

func TestInitialAdministratorMustChangePassword(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "settings-security.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if err := db.CreateUser("admin-1", "admin", "initial-hash", auth.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	user, err := db.FindUserByID("admin-1")
	if err != nil {
		t.Fatal(err)
	}
	if user == nil || !user.MustChangePassword {
		t.Fatalf("initial administrator must require a password change: %+v", user)
	}
	version := user.AuthVersion
	if err := db.UpdateUserPassword(user.ID, "new-hash"); err != nil {
		t.Fatal(err)
	}
	user, err = db.FindUserByID(user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if user.MustChangePassword {
		t.Fatal("password-change requirement was not cleared")
	}
	if user.AuthVersion != version+1 {
		t.Fatalf("auth version = %d, want %d", user.AuthVersion, version+1)
	}
}

func TestLoginFailureLockAndReset(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "login-lock.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.CreateSettingsUser("operator-1", "operator", "hash", auth.RoleOperator, ""); err != nil {
		t.Fatal(err)
	}

	var lockedUntil time.Time
	for attempt := 0; attempt < 5; attempt++ {
		var err error
		lockedUntil, _, err = db.RecordLoginFailure("operator-1", time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
	}
	if lockedUntil.IsZero() {
		t.Fatal("fifth failed login did not temporarily lock the account")
	}
	user, err := db.FindUserByID("operator-1")
	if err != nil {
		t.Fatal(err)
	}
	if user.FailedLoginAttempts != 5 || user.LockedUntil == "" {
		t.Fatalf("unexpected lock state: %+v", user)
	}
	if err := db.ClearLoginFailures(user.ID); err != nil {
		t.Fatal(err)
	}
	user, err = db.FindUserByID(user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if user.FailedLoginAttempts != 0 || user.LockedUntil != "" {
		t.Fatalf("login lock was not cleared: %+v", user)
	}
}

func TestAdministrativePasswordResetRequiresReplacement(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "admin-reset.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.CreateSettingsUser("user-1", "operator", "old-hash", auth.RoleOperator, ""); err != nil {
		t.Fatal(err)
	}
	user, err := db.FindUserByID("user-1")
	if err != nil {
		t.Fatal(err)
	}
	if user == nil || !user.MustChangePassword {
		t.Fatalf("new settings user must replace the temporary password: %+v", user)
	}
	if err := db.UpdateUserPassword(user.ID, "owned-hash"); err != nil {
		t.Fatal(err)
	}
	user, _ = db.FindUserByID(user.ID)
	version := user.AuthVersion
	if err := db.ResetUserPassword(user.ID, "temporary-hash"); err != nil {
		t.Fatal(err)
	}
	user, err = db.FindUserByID(user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !user.MustChangePassword {
		t.Fatal("administrative reset did not require password replacement")
	}
	if user.AuthVersion != version+1 {
		t.Fatalf("auth version = %d, want %d", user.AuthVersion, version+1)
	}
}

func TestRevokeUserSessionsUsesExpectedVersion(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "session-revoke.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.CreateSettingsUser("user-2", "auditor", "hash", auth.RoleReadOnly, ""); err != nil {
		t.Fatal(err)
	}
	user, err := db.FindUserByID("user-2")
	if err != nil {
		t.Fatal(err)
	}
	if revoked, err := db.RevokeUserSessions(user.ID, user.AuthVersion+1); err != nil || revoked {
		t.Fatalf("stale session unexpectedly revoked current credentials: revoked=%v err=%v", revoked, err)
	}
	if revoked, err := db.RevokeUserSessions(user.ID, user.AuthVersion); err != nil || !revoked {
		t.Fatalf("current session was not revoked: revoked=%v err=%v", revoked, err)
	}
	updated, err := db.FindUserByID(user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.AuthVersion != user.AuthVersion+1 {
		t.Fatalf("auth version = %d, want %d", updated.AuthVersion, user.AuthVersion+1)
	}
}

func TestRefreshSessionRotationIsSingleUseAndRevocable(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "refresh-rotation.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.CreateSettingsUser("user-refresh", "refresh-user", "hash", auth.RoleOperator, ""); err != nil {
		t.Fatal(err)
	}
	user, err := db.FindUserByID("user-refresh")
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().UTC().Add(time.Hour)
	if err := db.CreateRefreshSession(user.ID, user.AuthVersion, "refresh-jti-1", expires); err != nil {
		t.Fatal(err)
	}

	rotation, err := db.RotateRefreshSession(user.ID, user.AuthVersion, "refresh-jti-1", "refresh-jti-2", expires, 15*time.Minute)
	if err != nil || rotation != api.RefreshSessionActive {
		t.Fatalf("initial refresh rotation failed: result=%v err=%v", rotation, err)
	}
	rotation, err = db.RotateRefreshSession(user.ID, user.AuthVersion, "refresh-jti-1", "refresh-jti-replay", expires, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if rotation != api.RefreshSessionNotActive {
		t.Fatalf("consumed refresh token result = %q, want not_active", rotation)
	}

	revoked, err := db.RevokeUserSessions(user.ID, user.AuthVersion)
	if err != nil || !revoked {
		t.Fatalf("session revocation failed: revoked=%v err=%v", revoked, err)
	}
	var remaining int
	if err := db.db.QueryRow(`SELECT COUNT(*) FROM auth_refresh_sessions WHERE user_id=?`, user.ID).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("refresh sessions remain after revocation: %d", remaining)
	}
}

func TestRefreshSessionExpiresAfterIdleWindow(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "refresh-idle.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.CreateSettingsUser("user-idle", "idle-user", "hash", auth.RoleOperator, ""); err != nil {
		t.Fatal(err)
	}
	user, err := db.FindUserByID("user-idle")
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().UTC().Add(time.Hour)
	if err := db.CreateRefreshSession(user.ID, user.AuthVersion, "refresh-idle", expires); err != nil {
		t.Fatal(err)
	}
	stale := time.Now().UTC().Add(-16 * time.Minute).Format(time.RFC3339Nano)
	if _, err := db.db.Exec(`UPDATE auth_refresh_sessions SET last_activity=? WHERE user_id=?`, stale, user.ID); err != nil {
		t.Fatal(err)
	}
	result, err := db.TouchRefreshSession(user.ID, user.AuthVersion, "refresh-idle", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if result != api.RefreshSessionIdleExpired {
		t.Fatalf("idle refresh result = %q, want idle_expired", result)
	}
}

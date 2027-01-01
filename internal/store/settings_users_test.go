package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/secentral/secentral/internal/auth"
	"github.com/secentral/secentral/internal/model"
)

func TestLastActiveAdministratorProtectedAtomically(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "settings.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateSettingsUser("admin-1", "admin-one", "hash", auth.RoleAdmin, ""); err != nil {
		t.Fatal(err)
	}

	if err := db.UpdateUser("admin-1", "admin-one", auth.RoleOperator, ""); !errors.Is(err, model.ErrLastActiveAdministrator) {
		t.Fatalf("demoting last admin error = %v", err)
	}
	if err := db.SetUserStatus("admin-1", "suspended"); !errors.Is(err, model.ErrLastActiveAdministrator) {
		t.Fatalf("suspending last admin error = %v", err)
	}
	if err := db.DeleteUser("admin-1"); !errors.Is(err, model.ErrLastActiveAdministrator) {
		t.Fatalf("deleting last admin error = %v", err)
	}

	if err := db.CreateSettingsUser("admin-2", "admin-two", "hash", auth.RoleAdmin, ""); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateUser("admin-1", "admin-one", auth.RoleOperator, ""); err != nil {
		t.Fatalf("demoting one of two admins: %v", err)
	}
}

func TestLoginFailureCounterIsAtomic(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "login-lock.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateSettingsUser("user-1", "operator-one", "hash", auth.RoleOperator, ""); err != nil {
		t.Fatal(err)
	}

	const attempts = 12
	errorsCh := make(chan error, attempts)
	for i := 0; i < attempts; i++ {
		go func() {
			_, _, err := db.RecordLoginFailure("user-1", time.Date(2026, 8, 5, 1, 0, 0, 0, time.UTC))
			errorsCh <- err
		}()
	}
	for i := 0; i < attempts; i++ {
		if err := <-errorsCh; err != nil {
			t.Fatalf("RecordLoginFailure: %v", err)
		}
	}
	user, err := db.FindUserByID("user-1")
	if err != nil {
		t.Fatal(err)
	}
	if user.FailedLoginAttempts != attempts {
		t.Fatalf("failed attempts = %d, want %d", user.FailedLoginAttempts, attempts)
	}
	lockedUntil, err := time.Parse(time.RFC3339, user.LockedUntil)
	if err != nil {
		t.Fatalf("locked_until = %q: %v", user.LockedUntil, err)
	}
	want := time.Date(2026, 8, 5, 2, 0, 0, 0, time.UTC)
	if !lockedUntil.Equal(want) {
		t.Fatalf("locked until = %v, want %v", lockedUntil, want)
	}
}

func TestUserProfileEditOnlyRevokesWhenIdentityClaimsChange(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "user-profile.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.CreateSettingsUser("user-1", "operator-one", "hash", auth.RoleOperator, "old@example.test"); err != nil {
		t.Fatal(err)
	}
	before, err := db.FindUserByID("user-1")
	if err != nil || before == nil {
		t.Fatalf("load user before edit: user=%v err=%v", before, err)
	}

	if err := db.UpdateUser("user-1", "operator-one", auth.RoleOperator, "new@example.test"); err != nil {
		t.Fatal(err)
	}
	afterEmail, err := db.FindUserByID("user-1")
	if err != nil || afterEmail == nil {
		t.Fatalf("load user after email edit: user=%v err=%v", afterEmail, err)
	}
	if afterEmail.AuthVersion != before.AuthVersion {
		t.Fatalf("email-only edit revoked session: auth_version=%d want=%d", afterEmail.AuthVersion, before.AuthVersion)
	}

	if err := db.UpdateUser("user-1", "operator-renamed", auth.RoleOperator, "new@example.test"); err != nil {
		t.Fatal(err)
	}
	afterUsername, err := db.FindUserByID("user-1")
	if err != nil || afterUsername == nil {
		t.Fatalf("load user after username edit: user=%v err=%v", afterUsername, err)
	}
	if afterUsername.AuthVersion != before.AuthVersion+1 {
		t.Fatalf("username edit auth_version=%d want=%d", afterUsername.AuthVersion, before.AuthVersion+1)
	}

	if err := db.UpdateUser("user-1", "operator-renamed", auth.RoleReadOnly, "new@example.test"); err != nil {
		t.Fatal(err)
	}
	afterRole, err := db.FindUserByID("user-1")
	if err != nil || afterRole == nil {
		t.Fatalf("load user after role edit: user=%v err=%v", afterRole, err)
	}
	if afterRole.AuthVersion != before.AuthVersion+2 {
		t.Fatalf("role edit auth_version=%d want=%d", afterRole.AuthVersion, before.AuthVersion+2)
	}
}

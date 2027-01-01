package store

import (
	"fmt"
	"strings"
)

// migrateAuthRefreshActivity upgrades refresh sessions created before idle
// enforcement. Existing rows inherit their creation time and therefore cannot
// be silently revived after the inactivity window has elapsed.
func (s *DB) migrateAuthRefreshActivity() error {
	if _, err := s.db.Exec(`ALTER TABLE auth_refresh_sessions ADD COLUMN last_activity TEXT NOT NULL DEFAULT ''`); err != nil &&
		!strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
		return fmt.Errorf("migrate refresh session activity: %w", err)
	}
	if _, err := s.db.Exec(`UPDATE auth_refresh_sessions SET last_activity=created_at WHERE last_activity=''`); err != nil {
		return fmt.Errorf("backfill refresh session activity: %w", err)
	}
	return nil
}

// Blocklist definitions, runtime state and seeds.
package store

import (
	"database/sql"
	"fmt"
	"time"
)

type Blocklist struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	URL             string     `json:"url"`
	Category        string     `json:"category"` // "dns" or "ip"
	Description     string     `json:"description"`
	Format          string     `json:"format"` // "auto", "ublock", "adguard", "hosts", "domains", "domains_wildcard", "regex", "unbound", "rpz", "cidr"
	Enabled         bool       `json:"enabled"`
	LastFetched     *time.Time `json:"last_fetched,omitempty"`
	EntryCount      int        `json:"entry_count"`
	Status          string     `json:"status"`
	LastKnownCount  int        `json:"last_known_count"`
	LastError       string     `json:"last_error"`
	LastAttemptedAt *time.Time `json:"last_attempted_at,omitempty"`
	LastSucceededAt *time.Time `json:"last_succeeded_at,omitempty"`
}

func (s *DB) ListBlocklists() ([]Blocklist, error) {
	rows, err := s.db.Query(
		`SELECT id,name,url,category,COALESCE(description,''),COALESCE(format,''),enabled,last_fetched,entry_count,
		 status,last_known_count,COALESCE(last_error,''),last_attempted_at,last_succeeded_at 
		 FROM blocklists ORDER BY category,name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var lists []Blocklist
	for rows.Next() {
		var bl Blocklist
		var enabled int
		var lastFetched, lastErr, lastAttempted, lastSucceeded sql.NullString
		if err := rows.Scan(&bl.ID, &bl.Name, &bl.URL, &bl.Category,
			&bl.Description, &bl.Format, &enabled, &lastFetched, &bl.EntryCount,
			&bl.Status, &bl.LastKnownCount, &lastErr, &lastAttempted, &lastSucceeded); err != nil {
			return nil, err
		}
		bl.Enabled = enabled == 1
		bl.LastError = lastErr.String
		if lastFetched.Valid {
			t, _ := time.Parse(time.RFC3339, lastFetched.String)
			bl.LastFetched = &t
		}
		if lastAttempted.Valid {
			t, _ := time.Parse(time.RFC3339, lastAttempted.String)
			bl.LastAttemptedAt = &t
		}
		if lastSucceeded.Valid {
			t, _ := time.Parse(time.RFC3339, lastSucceeded.String)
			bl.LastSucceededAt = &t
		}
		lists = append(lists, bl)
	}
	return lists, rows.Err()
}

func (s *DB) GetBlocklist(id string) (*Blocklist, error) {
	var bl Blocklist
	var enabled int
	var lastFetched, lastErr, lastAttempted, lastSucceeded sql.NullString
	err := s.db.QueryRow(
		`SELECT id,name,url,category,COALESCE(description,''),COALESCE(format,''),enabled,last_fetched,entry_count,
		 status,last_known_count,COALESCE(last_error,''),last_attempted_at,last_succeeded_at 
		 FROM blocklists WHERE id=?`, id).
		Scan(&bl.ID, &bl.Name, &bl.URL, &bl.Category,
			&bl.Description, &bl.Format, &enabled, &lastFetched, &bl.EntryCount,
			&bl.Status, &bl.LastKnownCount, &lastErr, &lastAttempted, &lastSucceeded)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	bl.Enabled = enabled == 1
	bl.LastError = lastErr.String
	if lastFetched.Valid {
		t, _ := time.Parse(time.RFC3339, lastFetched.String)
		bl.LastFetched = &t
	}
	if lastAttempted.Valid {
		t, _ := time.Parse(time.RFC3339, lastAttempted.String)
		bl.LastAttemptedAt = &t
	}
	if lastSucceeded.Valid {
		t, _ := time.Parse(time.RFC3339, lastSucceeded.String)
		bl.LastSucceededAt = &t
	}
	return &bl, nil
}

func (s *DB) AddBlocklist(bl Blocklist) error {
	_, err := s.db.Exec(
		`INSERT OR IGNORE INTO blocklists(id,name,url,category,description,format,enabled,entry_count) VALUES(?,?,?,?,?,?,?,0)`,
		bl.ID, bl.Name, bl.URL, bl.Category, bl.Description, bl.Format, boolInt(bl.Enabled))
	return err
}

func (s *DB) ToggleBlocklist(id string, enabled bool) error {
	res, err := s.db.Exec(`UPDATE blocklists SET enabled=? WHERE id=?`, boolInt(enabled), id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("blocklist %s not found", id)
	}
	return nil
}

func (s *DB) DeleteBlocklist(id string) error {
	res, err := s.db.Exec(`DELETE FROM blocklists WHERE id=?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("blocklist %s not found", id)
	}
	return nil
}

func (s *DB) UpdateBlocklistStats(id string, count int) error {
	_, err := s.db.Exec(`UPDATE blocklists SET entry_count=?, last_fetched=?, last_known_count=?, status='active' WHERE id=?`, count, time.Now().Format(time.RFC3339), count, id)
	return err
}

func (s *DB) UpdateBlocklistState(id string, status string, count int, lastErr string, attempted bool, succeeded bool) error {
	now := time.Now().Format(time.RFC3339)

	query := `UPDATE blocklists SET status=?, entry_count=?, last_known_count=?, last_error=?`
	args := []any{status, count, count, lastErr}

	if attempted {
		query += `, last_attempted_at=?`
		args = append(args, now)
	}
	if succeeded {
		query += `, last_succeeded_at=?, last_fetched=?`
		args = append(args, now, now)
	}

	query += ` WHERE id=?`
	args = append(args, id)

	_, err := s.db.Exec(query, args...)
	return err
}

// SeedBlocklists inserts or refreshes the built-in catalog. User state
// (enabled flag, counters and timestamps) is preserved, while source URLs and
// formats can be corrected by software upgrades. Built-in lists remain opt-in
// on a fresh database.
func (s *DB) SeedBlocklists(lists []Blocklist) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	// Spamhaus merged EDROP into DROP. Remove the obsolete seeded source so it
	// cannot keep returning an empty feed forever on upgraded installations.
	if _, err := tx.Exec(`DELETE FROM blocklists WHERE id='spamhaus-edrop'`); err != nil {
		tx.Rollback()
		return err
	}
	stmt, err := tx.Prepare(
		`INSERT INTO blocklists(id,name,url,category,description,format,enabled,entry_count)
		 VALUES(?,?,?,?,?,?,?,0)
		 ON CONFLICT(id) DO UPDATE SET
		 name=excluded.name, url=excluded.url, category=excluded.category,
		 description=excluded.description, format=excluded.format`)
	if err != nil {
		tx.Rollback()
		return err
	}
	defer stmt.Close()
	for _, bl := range lists {
		// All blocklists default to enabled=0 when seeded
		if _, err := stmt.Exec(bl.ID, bl.Name, bl.URL, bl.Category, bl.Description, bl.Format, 0); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// ListEnabledBlocklists returns only the enabled lists, used by the
// scheduler to know which lists to fetch.
func (s *DB) ListEnabledBlocklists() ([]Blocklist, error) {
	rows, err := s.db.Query(
		`SELECT id,name,url,category,COALESCE(description,''),COALESCE(format,''),enabled,last_fetched,entry_count FROM blocklists WHERE enabled=1 ORDER BY category,name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var lists []Blocklist
	for rows.Next() {
		var bl Blocklist
		var enabled int
		var lastFetched sql.NullString
		if err := rows.Scan(&bl.ID, &bl.Name, &bl.URL, &bl.Category,
			&bl.Description, &bl.Format, &enabled, &lastFetched, &bl.EntryCount); err != nil {
			return nil, err
		}
		bl.Enabled = enabled == 1
		if lastFetched.Valid {
			t, _ := time.Parse(time.RFC3339, lastFetched.String)
			bl.LastFetched = &t
		}
		lists = append(lists, bl)
	}
	return lists, rows.Err()
}

// ── DNS Overrides (White/Black) ────────────────────────────────

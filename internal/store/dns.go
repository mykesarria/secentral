// DNS override persistence.
package store

import (
	"fmt"
	"time"

	"github.com/secentral/secentral/internal/api"
)

func (s *DB) ListDNSOverrides(overrideType string) ([]api.DNSOverride, error) {
	query := `SELECT id, domain, type, created_at, created_by FROM dns_overrides`
	var args []any
	if overrideType != "" {
		query += ` WHERE type=?`
		args = append(args, overrideType)
	}
	query += ` ORDER BY created_at DESC`

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := make([]api.DNSOverride, 0)
	for rows.Next() {
		var o api.DNSOverride
		var createdAt string
		if err := rows.Scan(&o.ID, &o.Domain, &o.Type, &createdAt, &o.CreatedBy); err != nil {
			return nil, err
		}
		o.CreatedAt, _ = time.Parse(time.RFC3339, createdAt)
		list = append(list, o)
	}
	return list, rows.Err()
}

func (s *DB) AddDNSOverride(o api.DNSOverride) error {
	_, err := s.db.Exec(
		`INSERT INTO dns_overrides(id, domain, type, created_at, created_by) VALUES(?,?,?,?,?)`,
		o.ID, o.Domain, o.Type, o.CreatedAt.Format(time.RFC3339), o.CreatedBy)
	return err
}

func (s *DB) DeleteDNSOverride(id string) error {
	res, err := s.db.Exec(`DELETE FROM dns_overrides WHERE id=?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("override %s not found", id)
	}
	return nil
}

// ── Helpers ───────────────────────────────────────────────────

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

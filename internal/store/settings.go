// Generic persisted configuration accessors.
package store

import (
	"database/sql"
	"encoding/json"
)

func (s *DB) GetAllConfigs() (map[string]string, error) {
	rows, err := s.db.Query(`SELECT key, value FROM config`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	configs := make(map[string]string)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		// Try to unmarshal JSON strings to pure strings if they are JSON strings
		var unmarshaled string
		if err := json.Unmarshal([]byte(v), &unmarshaled); err == nil {
			configs[k] = unmarshaled
		} else {
			configs[k] = v // if it wasn't a valid JSON string (e.g. object), keep raw
		}
	}
	return configs, rows.Err()
}

func (s *DB) SetConfig(key string, value any) error {
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
		key, string(b))
	return err
}

func (s *DB) SetConfigs(configs map[string]string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	for k, v := range configs {
		b, err := json.Marshal(v)
		if err != nil {
			tx.Rollback()
			return err
		}
		_, err = tx.Exec(`INSERT INTO config(key, value) VALUES(?, ?)
			ON CONFLICT(key) DO UPDATE SET value=excluded.value`, k, string(b))
		if err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func (s *DB) GetConfig(key string, dst any) error {
	var raw string
	err := s.db.QueryRow(`SELECT value FROM config WHERE key=?`, key).Scan(&raw)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(raw), dst)
}

// ── Blocklists ────────────────────────────────────────────────

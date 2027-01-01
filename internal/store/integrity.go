package store

import (
	"encoding/json"
	"fmt"
	"strings"
)

// decodeStoredJSON treats corruption in desired-state columns as a hard error.
// Silently converting malformed JSON into empty address/member lists could make
// reconciliation remove working network state while the database appeared valid.
func decodeStoredJSON(label, raw string, destination any) error {
	if strings.TrimSpace(raw) == "" {
		raw = "[]"
	}
	if err := json.Unmarshal([]byte(raw), destination); err != nil {
		return fmt.Errorf("decode persisted %s: %w", label, err)
	}
	return nil
}

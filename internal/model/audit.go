package model

// AuditJournalRequest is the bounded, validated request sent by the Manager to
// the privileged Net-Daemon. Service identifiers are symbolic; unit names are
// resolved exclusively by the daemon so the web API can never pass arbitrary
// journalctl selectors.
type AuditJournalRequest struct {
	ServiceIDs   []string `json:"service_ids,omitempty"`
	SinceMinutes int      `json:"since_minutes"`
	Limit        int      `json:"limit"`
}

// AuditJournalEntry is the normalized subset of a journald record exposed to
// the authenticated observability API. It deliberately omits raw environment,
// command line and credential-bearing journal fields.
type AuditJournalEntry struct {
	ID        string `json:"id"`
	Timestamp string `json:"timestamp"`
	Service   string `json:"service"`
	Unit      string `json:"unit"`
	Level     string `json:"level"`
	Priority  int    `json:"priority"`
	PID       int    `json:"pid,omitempty"`
	Message   string `json:"message"`
}

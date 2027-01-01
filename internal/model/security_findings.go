package model

import "time"

// SecurityFinding is the cross-source read model introduced in Security S6.
// It normalizes shape and operational priority without erasing provenance.
// Repeated observations remain separate until S7 introduces correlation.
type SecurityFinding struct {
	ID             string `json:"id"`
	Source         string `json:"source"`
	Class          string `json:"class"`
	Severity       string `json:"severity"`
	Status         string `json:"status"`
	Category       string `json:"category,omitempty"`
	Title          string `json:"title"`
	Description    string `json:"description,omitempty"`
	Resource       string `json:"resource,omitempty"`
	Recommendation string `json:"recommendation,omitempty"`
	ObservedAt     string `json:"observed_at"`
	Scope          string `json:"scope"`
	SourceRef      string `json:"source_ref"`
}

// SecurityFindingQuery is bounded because the Manager may merge persisted
// local scanner observations with recent Suricata EVE alerts.
type SecurityFindingQuery struct {
	Since    time.Time
	Until    time.Time
	Source   string
	Class    string
	Severity string
	Status   string
	Search   string
	Limit    int
}

type SecurityFindingPage struct {
	Since        time.Time         `json:"since"`
	Until        time.Time         `json:"until"`
	Limit        int               `json:"limit"`
	Findings     []SecurityFinding `json:"findings"`
	Truncated    bool              `json:"truncated"`
	SourceErrors map[string]string `json:"source_errors,omitempty"`
	GeneratedAt  time.Time         `json:"generated_at"`
}

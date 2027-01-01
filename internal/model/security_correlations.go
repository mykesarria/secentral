package model

import "time"

// SecurityCorrelation is a read-only S7 relationship between observations
// from distinct security sources. It never authorizes or triggers enforcement.
type SecurityCorrelation struct {
	ID             string                        `json:"id"`
	Kind           string                        `json:"kind"`
	Severity       string                        `json:"severity"`
	Confidence     string                        `json:"confidence"`
	Status         string                        `json:"status"`
	Title          string                        `json:"title"`
	Summary        string                        `json:"summary"`
	Scope          string                        `json:"scope"`
	FirstSeen      string                        `json:"first_seen"`
	LastSeen       string                        `json:"last_seen"`
	Entities       []SecurityCorrelationEntity   `json:"entities"`
	Evidence       []SecurityCorrelationEvidence `json:"evidence"`
	Rationale      []string                      `json:"rationale"`
	Recommendation string                        `json:"recommendation"`
}

type SecurityCorrelationEntity struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type SecurityCorrelationEvidence struct {
	Source     string `json:"source"`
	Type       string `json:"type"`
	ObservedAt string `json:"observed_at"`
	Title      string `json:"title"`
	Resource   string `json:"resource,omitempty"`
	SourceRef  string `json:"source_ref"`
}

type SecurityCorrelationQuery struct {
	Since      time.Time
	Until      time.Time
	Kind       string
	Severity   string
	Confidence string
	Status     string
	Search     string
	Limit      int
}

type SecurityCorrelationPage struct {
	Since        time.Time             `json:"since"`
	Until        time.Time             `json:"until"`
	Limit        int                   `json:"limit"`
	Correlations []SecurityCorrelation `json:"correlations"`
	Truncated    bool                  `json:"truncated"`
	SourceErrors map[string]string     `json:"source_errors,omitempty"`
	GeneratedAt  time.Time             `json:"generated_at"`
}

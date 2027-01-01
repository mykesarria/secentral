package dnsobserver

import (
	"net"
	"strings"
	"time"
)

// Observation is a client-specific DNS response observed through dnstap.
type Observation struct {
	ClientIP           string
	QueryName          string
	QueryType          uint16
	AnswerIPs          []string
	CNAMEs             []string
	ResponseCode       uint8
	RecursionAvailable bool
	Blocked            bool
	Action             string
	Transport          string
	ObservedAt         time.Time
	ExpiresAt          time.Time
}

// Event is a compact DNS audit item kept in memory for the live interface.
// It intentionally does not include response data, only the fields required to
// prove when a policy decision was observed.
type Event struct {
	ClientIP     string    `json:"client_ip"`
	Domain       string    `json:"domain"`
	QueryType    uint16    `json:"query_type"`
	ResponseCode uint8     `json:"response_code"`
	Blocked      bool      `json:"blocked"`
	Action       string    `json:"action"`
	Transport    string    `json:"transport"`
	ObservedAt   time.Time `json:"observed_at"`
}

// Telemetry is the cumulative dnstap view for the current Manager process plus
// short-window rates and recent events.
type Telemetry struct {
	Available    bool    `json:"available"`
	Running      bool    `json:"running"`
	Streams      int     `json:"streams"`
	Source       string  `json:"source"`
	QueriesTotal uint64  `json:"queries_total"`
	BlockedTotal uint64  `json:"blocked_total"`
	AllowedTotal uint64  `json:"allowed_total"`
	BlockedRate  float64 `json:"blocked_rate"`
	AllowedRate  float64 `json:"allowed_rate"`
	Recent       []Event `json:"recent"`
}

// Resolution is the result used to enrich a network connection.
type Resolution struct {
	Name       string
	Aliases    []string
	QueryType  uint16
	Source     string
	Confidence string
	ObservedAt time.Time
	ExpiresAt  time.Time
}

func normalizeIP(value string) string {
	ip := net.ParseIP(strings.TrimSpace(value))
	if ip == nil {
		return ""
	}
	return ip.String()
}

func normalizeDomain(value string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
}

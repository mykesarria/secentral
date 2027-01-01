package model

import (
	"encoding/json"
	"time"
)

// SuricataConfig is the desired IDS/IPS state persisted by the Manager and
// rendered by the privileged Net-Daemon. Only IPS mode is allowed to attach
// NFQUEUE rules to nftables; IDS remains a passive AF_PACKET observer.
type SuricataConfig struct {
	Mode         string   `json:"mode"`
	Profile      string   `json:"profile"`
	Interface    string   `json:"interface"`
	HomeNetworks []string `json:"home_networks"`
	MaxPending   int      `json:"max_pending"`
	Autostart    bool     `json:"autostart"`
}

type SuricataSourceState struct {
	Enabled     bool       `json:"enabled"`
	LastUpdated *time.Time `json:"last_updated,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
}

type SuricataRuleSource struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	License     string     `json:"license"`
	Enabled     bool       `json:"enabled"`
	LastUpdated *time.Time `json:"last_updated,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
}

type SuricataAlert struct {
	Timestamp   time.Time `json:"timestamp"`
	SignatureID int64     `json:"signature_id"`
	Signature   string    `json:"signature"`
	Category    string    `json:"category"`
	Severity    int       `json:"severity"`
	Action      string    `json:"action"`
	SourceIP    string    `json:"source_ip"`
	SourcePort  int       `json:"source_port,omitempty"`
	DestIP      string    `json:"dest_ip"`
	DestPort    int       `json:"dest_port,omitempty"`
	Protocol    string    `json:"protocol"`
	AppProtocol string    `json:"app_protocol,omitempty"`
	Interface   string    `json:"interface,omitempty"`
}

// SuricataAlertQuery is sent to the privileged daemon because it owns the
// Suricata log paths. Since and Until are explicit so every UI consumer uses
// the same time window and a page never depends on process-local state.
type SuricataAlertQuery struct {
	Since    time.Time `json:"since"`
	Until    time.Time `json:"until"`
	Limit    int       `json:"limit"`
	Offset   int       `json:"offset"`
	Severity string    `json:"severity,omitempty"`
	Action   string    `json:"action,omitempty"`
	Search   string    `json:"search,omitempty"`
}

type SuricataAlertPage struct {
	Since         time.Time       `json:"since"`
	Until         time.Time       `json:"until"`
	Total         int             `json:"total"`
	PeriodTotal   int             `json:"period_total"`
	PeriodBlocked int             `json:"period_blocked"`
	PeriodAlerted int             `json:"period_alerted"`
	Limit         int             `json:"limit"`
	Offset        int             `json:"offset"`
	Alerts        []SuricataAlert `json:"alerts"`
	FilesRead     int             `json:"files_read"`
}

type SuricataCaptureRuntime struct {
	Available      bool       `json:"available"`
	Fresh          bool       `json:"fresh"`
	StatsAt        *time.Time `json:"stats_at,omitempty"`
	DecoderPackets uint64     `json:"decoder_packets"`
	KernelPackets  uint64     `json:"kernel_packets"`
	KernelDrops    uint64     `json:"kernel_drops"`
	EngineAlerts   uint64     `json:"engine_alerts"`
}

type SuricataRuntime struct {
	Installed             bool                   `json:"installed"`
	Version               string                 `json:"version,omitempty"`
	NFQSupported          bool                   `json:"nfq_supported"`
	ServiceStatus         string                 `json:"service_status"`
	ConfigValid           bool                   `json:"config_valid"`
	ConfigError           string                 `json:"config_error,omitempty"`
	RuleCount             int                    `json:"rule_count"`
	BlockingRuleCount     int                    `json:"blocking_rule_count"`
	AlertCount            int                    `json:"alert_count"`
	BlockedCount          int                    `json:"blocked_count"`
	AlertsToday           int                    `json:"alerts_today"`
	Alerts                []SuricataAlert        `json:"alerts"`
	OperatingMode         OperatingMode          `json:"operating_mode"`
	Interfaces            []string               `json:"interfaces"`
	SuggestedHomeNetworks []string               `json:"suggested_home_networks,omitempty"`
	ObservedAt            time.Time              `json:"observed_at"`
	Capture               SuricataCaptureRuntime `json:"capture"`
}

type SuricataApplyRequest struct {
	Config        SuricataConfig  `json:"config"`
	FirewallRules json.RawMessage `json:"firewall_rules"`
}

type SuricataRulesUpdateRequest struct {
	EnabledSources []string        `json:"enabled_sources"`
	Config         SuricataConfig  `json:"config"`
	FirewallRules  json.RawMessage `json:"firewall_rules"`
}

type SuricataRulesUpdateResult struct {
	RuleCount         int       `json:"rule_count"`
	BlockingRuleCount int       `json:"blocking_rule_count"`
	UpdatedAt         time.Time `json:"updated_at"`
	Output            string    `json:"output,omitempty"`
	Warnings          []string  `json:"warnings,omitempty"`
	Degraded          bool      `json:"degraded,omitempty"`
}

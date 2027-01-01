package model

import "errors"

// ErrLastActiveAdministrator is returned when an atomic user mutation would
// leave SECENTRAL without an active administrator. Keeping the sentinel in the
// model package lets the API and SQLite store share the same typed error
// without introducing a package cycle.
var ErrLastActiveAdministrator = errors.New("the last active administrator must remain active")

// GeneralSystemSettings contains privileged system-level values applied by the
// Net-Daemon. The Manager validates and persists the complete settings object;
// only this minimal subset crosses the privileged IPC boundary.
type GeneralSystemSettings struct {
	Mode          OperatingMode `json:"mode"`
	Hostname      string        `json:"hostname"`
	Timezone      string        `json:"timezone"`
	HostInterface string        `json:"host_interface,omitempty"`
	WANInterface  string        `json:"wan_interface,omitempty"`
	LANInterface  string        `json:"lan_interface,omitempty"`
}

type GeneralSystemSettingsResult struct {
	Applied         []string `json:"applied"`
	RestartRequired bool     `json:"restart_required"`
	ModeChanged     bool     `json:"mode_changed"`
}

type ServiceControlRequest struct {
	ServiceID string `json:"service_id"`
	Action    string `json:"action"`
}

// UnboundRuntimeStatus reports the result of reconciling an already-running
// Unbound service with the SECENTRAL resolver and dnstap runtime. Reconciliation
// never starts a service that the administrator left disabled.
type UnboundRuntimeStatus struct {
	Active         bool `json:"active"`
	DNSOwned       bool `json:"dns_owned"`
	DNSPolicyReady bool `json:"dns_policy_ready"`
	DoTLANReady    bool `json:"dot_lan_ready"`
	Reloaded       bool `json:"reloaded,omitempty"`
	Repaired       bool `json:"repaired,omitempty"`
}

// DNSFirewallPolicy is the effective service-driven firewall intent. DoT LAN
// opens only the local TLS listener path; AntiBypass governs forwarded client
// traffic and never blocks Unbound's own upstream DNS-over-TLS connection.
type DNSFirewallPolicy struct {
	AntiBypass bool `json:"anti_bypass"`
	DoTLAN     bool `json:"dot_lan"`
}

type ManagedServiceStatus struct {
	ID            string `json:"id"`
	Status        string `json:"status"`
	UnitType      string `json:"unit_type,omitempty"`
	SubState      string `json:"sub_state,omitempty"`
	PID           int    `json:"pid"`
	Memory        int64  `json:"memory"`
	CPUUsageNSec  int64  `json:"cpu_usage_nsec"`
	UptimeSeconds int64  `json:"uptime_seconds"`
}

type MaintenanceRequest struct {
	Action string `json:"action"`
}

type MaintenanceResult struct {
	Result   string `json:"result"`
	Deferred bool   `json:"deferred,omitempty"`
}

type DiagnosticRequest struct {
	Tool   string `json:"tool"`
	Target string `json:"target"`
}

type DiagnosticResult struct {
	Tool       string   `json:"tool"`
	Target     string   `json:"target"`
	Output     []string `json:"output"`
	Status     string   `json:"status"`
	DurationMS int64    `json:"duration_ms"`
}

type ConnectivityCheck struct {
	Label     string `json:"label"`
	Target    string `json:"target"`
	Status    string `json:"status"`
	LatencyMS int64  `json:"latency_ms,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

type DatabaseRestoreRequest struct {
	StagedPath     string `json:"staged_path"`
	ExpectedSHA256 string `json:"expected_sha256"`
}

type SystemUpdatesRequest struct {
	Force bool `json:"force"`
}

type SystemUpdatePackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Arch    string `json:"arch"`
}

type SystemUpdatesResponse struct {
	Total     int                   `json:"total"`
	Security  int                   `json:"security"`
	Kernel    string                `json:"kernel"`
	Packages  []SystemUpdatePackage `json:"packages"`
	CheckedAt string                `json:"checked_at"`
	Refreshed bool                  `json:"refreshed"`
	Stale     bool                  `json:"stale,omitempty"`
	Warning   string                `json:"warning,omitempty"`
}

// DNSOrchestrationConfig contains the complete set of parameters for Unbound runtime orchestration.
type DNSOrchestrationConfig struct {
	UpstreamProfile  string `json:"dns_upstream_profile"`
	UpstreamCustom   string `json:"dns_upstream_custom"`
	LocalDomain      string `json:"local_domain"`
	DomainForward    string `json:"domain_forward"`
	DNSSECEnabled    bool   `json:"dnssec_enabled"`
	DoTLANEnabled    bool   `json:"dot_lan_enabled"`
	BlockDNSBypass   bool   `json:"block_dns_bypass"`
	QNAMEProtections bool   `json:"qname_protections"`
	PrefetchEnabled  bool   `json:"prefetch_enabled"`
	ServeExpired     bool   `json:"serve_expired"`
	CacheMinTTL      int    `json:"cache_min_ttl"`
	CacheMaxTTL      int    `json:"cache_max_ttl"`
	HideIdentity     bool   `json:"hide_identity"`
}

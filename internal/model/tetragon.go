package model

// TetragonCompatibilityCheck is one deterministic prerequisite checked by the
// privileged Net-Daemon. Status is one of pass, warning, fail or unknown.
type TetragonCompatibilityCheck struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// TetragonRuntimeStatus contains only operational metadata. It deliberately
// does not expose the Tetragon gRPC endpoint to the Manager or browser.
type TetragonRuntimeStatus struct {
	Installed       bool   `json:"installed"`
	Version         string `json:"version,omitempty"`
	ServiceStatus   string `json:"service_status"`
	ServiceEnabled  bool   `json:"service_enabled"`
	SocketAvailable bool   `json:"socket_available"`
	EventLogReady   bool   `json:"event_log_ready"`
	EventLogBytes   int64  `json:"event_log_bytes"`
	OperatingMode   string `json:"operating_mode"`
	ObservedAt      string `json:"observed_at"`
}

// TetragonOverview is the read-only readiness view displayed by the initial
// eBPF module. It is safe to retrieve when Tetragon is absent.
type TetragonOverview struct {
	Runtime        TetragonRuntimeStatus        `json:"runtime"`
	Compatibility  []TetragonCompatibilityCheck `json:"compatibility"`
	Policies       []TetragonPolicyStatus       `json:"policies"`
	TetraAvailable bool                         `json:"tetra_available"`
	Warnings       []string                     `json:"warnings"`
}

// TetragonPolicyStatus is the bounded status of one SECENTRAL-managed
// observability policy. The browser never supplies policy YAML or filesystem
// paths: only fixed IDs from the privileged daemon's allowlist are exposed.
type TetragonPolicyStatus struct {
	ID              string `json:"id"`
	Title           string `json:"title"`
	Mode            string `json:"mode"`
	Enabled         bool   `json:"enabled"`
	Managed         bool   `json:"managed"`
	Drifted         bool   `json:"drifted"`
	RestartRequired bool   `json:"restart_required"`
	Detail          string `json:"detail"`
}

// TetragonPolicyUpdateRequest only carries an allowlisted policy ID and the
// desired enabled state. Arbitrary TracingPolicy content is intentionally not
// accepted over HTTP or IPC.
type TetragonPolicyUpdateRequest struct {
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
}

type TetragonPolicyUpdateResult struct {
	Policy     TetragonPolicyStatus `json:"policy"`
	Restarted  bool                 `json:"restarted"`
	ObservedAt string               `json:"observed_at"`
}

// TetragonProbeRequest keeps the potentially disruptive runtime BPF probe
// opt-in. Configuration probing never requests Runtime=true.
type TetragonProbeRequest struct {
	Runtime bool `json:"runtime"`
}

// TetragonProbeCommand is a bounded representation of one tetra probe call.
// Output is diagnostic text, never raw event data.
type TetragonProbeCommand struct {
	Available bool     `json:"available"`
	Success   bool     `json:"success"`
	Output    []string `json:"output"`
}

type TetragonProbeResult struct {
	Config     TetragonProbeCommand  `json:"config"`
	Runtime    *TetragonProbeCommand `json:"runtime,omitempty"`
	ObservedAt string                `json:"observed_at"`
}

// TetragonEventQuery is validated both by the HTTP API and by the privileged
// daemon before it controls the bounded JSON log reader.
type TetragonEventQuery struct {
	SinceMinutes int    `json:"since_minutes"`
	Limit        int    `json:"limit"`
	Category     string `json:"category,omitempty"`
}

// TetragonEvent is the normalized and redacted representation of an event.
// It intentionally omits raw JSON, environment values, container labels and
// unbounded command lines.
type TetragonEvent struct {
	Timestamp string `json:"timestamp"`
	Category  string `json:"category"`
	EventType string `json:"event_type"`
	Process   string `json:"process,omitempty"`
	PID       int    `json:"pid,omitempty"`
	UID       int    `json:"uid,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

type TetragonEventPage struct {
	GeneratedAt  string          `json:"generated_at"`
	SinceMinutes int             `json:"since_minutes"`
	Limit        int             `json:"limit"`
	LogAvailable bool            `json:"log_available"`
	LogBytes     int64           `json:"log_bytes"`
	Warning      string          `json:"warning,omitempty"`
	Events       []TetragonEvent `json:"events"`
}

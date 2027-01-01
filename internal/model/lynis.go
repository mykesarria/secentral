package model

// LynisRuntimeStatus describes only the local auditor runtime. It deliberately
// does not imply that a scan covers downstream hosts when SECENTRAL is a gateway.
type LynisRuntimeStatus struct {
	Installed     bool   `json:"installed"`
	Ready         bool   `json:"ready"`
	Version       string `json:"version,omitempty"`
	TimerStatus   string `json:"timer_status"`
	TimerEnabled  bool   `json:"timer_enabled"`
	TimerMasked   bool   `json:"timer_masked"`
	ServiceStatus string `json:"service_status"`
	ServiceActive bool   `json:"service_active"`
	ScheduleSafe  bool   `json:"schedule_safe"`
	ScanRunning   bool   `json:"scan_running"`
	IssueCode     string `json:"issue_code,omitempty"`
	IssueMessage  string `json:"issue_message,omitempty"`
	OperatingMode string `json:"operating_mode"`
	ObservedAt    string `json:"observed_at"`
}

type LynisFinding struct {
	Kind     string `json:"kind"`
	TestID   string `json:"test_id,omitempty"`
	Message  string `json:"message"`
	Context  string `json:"context,omitempty"`
	Solution string `json:"solution,omitempty"`
}

// LynisReportEntry is one bounded key/value item from the Lynis report. The
// privileged temporary filename, command output and comments are deliberately
// excluded; operators receive the complete normalized report content instead
// of a raw privileged file.
type LynisReportEntry struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// LynisScanResult is the normalized projection returned by the privileged
// Net-Daemon. Raw report/log paths and command output never cross IPC; Report
// contains only bounded, normalized report fields.
type LynisScanResult struct {
	Status          string             `json:"status"`
	StartedAt       string             `json:"started_at"`
	CompletedAt     string             `json:"completed_at"`
	DurationMS      int64              `json:"duration_ms"`
	Version         string             `json:"version,omitempty"`
	OperatingMode   string             `json:"operating_mode"`
	HardeningIndex  int                `json:"hardening_index"`
	TestsPerformed  int                `json:"tests_performed"`
	WarningCount    int                `json:"warning_count"`
	SuggestionCount int                `json:"suggestion_count"`
	ReportBytes     int64              `json:"report_bytes"`
	Findings        []LynisFinding     `json:"findings"`
	Report          []LynisReportEntry `json:"report"`
	Notice          string             `json:"notice,omitempty"`
}

type LynisScanSummary struct {
	ID              int64  `json:"id"`
	Status          string `json:"status"`
	StartedAt       string `json:"started_at"`
	CompletedAt     string `json:"completed_at"`
	DurationMS      int64  `json:"duration_ms"`
	Version         string `json:"version,omitempty"`
	OperatingMode   string `json:"operating_mode"`
	HardeningIndex  int    `json:"hardening_index"`
	TestsPerformed  int    `json:"tests_performed"`
	WarningCount    int    `json:"warning_count"`
	SuggestionCount int    `json:"suggestion_count"`
	ReportBytes     int64  `json:"report_bytes"`
	Notice          string `json:"notice,omitempty"`
	ErrorCode       string `json:"error_code,omitempty"`
	ErrorMessage    string `json:"error_message,omitempty"`
}

type LynisRun struct {
	Summary  LynisScanSummary   `json:"summary"`
	Findings []LynisFinding     `json:"findings"`
	Report   []LynisReportEntry `json:"report"`
}

type LynisOverview struct {
	Runtime   LynisRuntimeStatus `json:"runtime"`
	ScanState string             `json:"scan_state"`
	Active    *LynisScanSummary  `json:"active,omitempty"`
	Latest    *LynisScanSummary  `json:"latest,omitempty"`
}

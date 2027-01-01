package model

// ChkrootkitRuntimeStatus describes whether the local scanner can be used
// safely by SECENTRAL. It deliberately describes only the appliance itself;
// gateway mode does not imply that downstream LAN hosts are scanned.
type ChkrootkitRuntimeStatus struct {
	Installed     bool   `json:"installed"`
	Ready         bool   `json:"ready"`
	Version       string `json:"version,omitempty"`
	TimerStatus   string `json:"timer_status"`
	TimerEnabled  bool   `json:"timer_enabled"`
	TimerMasked   bool   `json:"timer_masked"`
	ServiceStatus string `json:"service_status"`
	ServiceMasked bool   `json:"service_masked"`
	ServiceActive bool   `json:"service_active"`
	DailyStatus   string `json:"daily_status"`
	DailyEnabled  bool   `json:"daily_enabled"`
	ScheduleSafe  bool   `json:"schedule_safe"`
	ScanRunning   bool   `json:"scan_running"`
	IssueCode     string `json:"issue_code,omitempty"`
	IssueMessage  string `json:"issue_message,omitempty"`
	OperatingMode string `json:"operating_mode"`
	ObservedAt    string `json:"observed_at"`
}

// ChkrootkitFinding is a bounded, normalized observation from one chkrootkit
// test. A finding is an indicator for operator review, not proof of compromise.
type ChkrootkitFinding struct {
	Kind    string `json:"kind"`
	Test    string `json:"test,omitempty"`
	Message string `json:"message"`
}

// ChkrootkitScanResult is the normalized projection returned by the privileged
// Net-Daemon. Raw stdout/stderr never crosses IPC or reaches the browser.
type ChkrootkitScanResult struct {
	Status          string              `json:"status"`
	StartedAt       string              `json:"started_at"`
	CompletedAt     string              `json:"completed_at"`
	DurationMS      int64               `json:"duration_ms"`
	Version         string              `json:"version,omitempty"`
	OperatingMode   string              `json:"operating_mode"`
	TestsChecked    int                 `json:"tests_checked"`
	CleanCount      int                 `json:"clean_count"`
	SignalCount     int                 `json:"signal_count"`
	IncompleteCount int                 `json:"incomplete_count"`
	OutputBytes     int64               `json:"output_bytes"`
	Findings        []ChkrootkitFinding `json:"findings"`
	Notice          string              `json:"notice,omitempty"`
}

// ChkrootkitScanSummary is persisted for every attempt, including running and
// failed scans. Failure fields contain only SECENTRAL-normalized operator-safe
// information; privileged command output is never persisted.
type ChkrootkitScanSummary struct {
	ID              int64  `json:"id"`
	Status          string `json:"status"`
	StartedAt       string `json:"started_at"`
	CompletedAt     string `json:"completed_at"`
	DurationMS      int64  `json:"duration_ms"`
	Version         string `json:"version,omitempty"`
	OperatingMode   string `json:"operating_mode"`
	TestsChecked    int    `json:"tests_checked"`
	CleanCount      int    `json:"clean_count"`
	SignalCount     int    `json:"signal_count"`
	IncompleteCount int    `json:"incomplete_count"`
	OutputBytes     int64  `json:"output_bytes"`
	Notice          string `json:"notice,omitempty"`
	ErrorCode       string `json:"error_code,omitempty"`
	ErrorMessage    string `json:"error_message,omitempty"`
}

func (s ChkrootkitScanSummary) OtherCount() int {
	other := s.TestsChecked - s.CleanCount - s.SignalCount - s.IncompleteCount
	if other < 0 {
		return 0
	}
	return other
}

type ChkrootkitRun struct {
	Summary  ChkrootkitScanSummary `json:"summary"`
	Findings []ChkrootkitFinding   `json:"findings"`
}

// ChkrootkitOverview keeps the execution lifecycle explicit. ScanState is one
// of idle, running, completed or failed. Latest is the most recent terminal
// attempt while Active is present only during a running scan.
type ChkrootkitOverview struct {
	Runtime   ChkrootkitRuntimeStatus `json:"runtime"`
	ScanState string                  `json:"scan_state"`
	Active    *ChkrootkitScanSummary  `json:"active,omitempty"`
	Latest    *ChkrootkitScanSummary  `json:"latest,omitempty"`
}

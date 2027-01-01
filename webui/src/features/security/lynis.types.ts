export interface LynisRuntimeStatus {
  installed: boolean
  ready: boolean
  version?: string
  timer_status: string
  timer_enabled: boolean
  timer_masked: boolean
  service_status: string
  service_active: boolean
  schedule_safe: boolean
  scan_running: boolean
  issue_code?: string
  issue_message?: string
  operating_mode: 'host' | 'gateway'
  observed_at: string
}

export interface LynisFinding {
  kind: 'warning' | 'suggestion'
  test_id?: string
  message: string
  context?: string
  solution?: string
}

export interface LynisReportEntry {
  key: string
  value: string
}

export interface LynisScanSummary {
  id: number
  status: string
  started_at: string
  completed_at: string
  duration_ms: number
  version?: string
  operating_mode: 'host' | 'gateway'
  hardening_index: number
  tests_performed: number
  warning_count: number
  suggestion_count: number
  report_bytes: number
  notice?: string
  error_code?: string
  error_message?: string
}

export interface LynisRun {
  summary: LynisScanSummary
  findings: LynisFinding[]
  report: LynisReportEntry[]
}

export interface LynisOverview {
  runtime: LynisRuntimeStatus
  scan_state: string
  active?: LynisScanSummary
  latest?: LynisScanSummary
}

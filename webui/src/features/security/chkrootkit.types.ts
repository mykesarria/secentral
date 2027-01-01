export type ChkrootkitFindingKind =
  | 'infected_indicator'
  | 'vulnerable_disabled'
  | 'packet_sniffer'
  | 'warning'
  | 'suspicious'
  | 'not_tested'
  | 'not_found'

export type ChkrootkitScanState = 'idle' | 'running' | 'completed' | 'failed'

export interface ChkrootkitRuntimeStatus {
  installed: boolean
  ready: boolean
  version?: string
  timer_status: string
  timer_enabled: boolean
  timer_masked: boolean
  service_status: string
  service_masked: boolean
  service_active: boolean
  daily_status: string
  daily_enabled: boolean
  schedule_safe: boolean
  scan_running: boolean
  issue_code?: string
  issue_message?: string
  operating_mode: 'host' | 'gateway'
  observed_at: string
}

export interface ChkrootkitFinding {
  kind: ChkrootkitFindingKind
  test?: string
  message: string
}

export interface ChkrootkitScanSummary {
  id: number
  status: 'running' | 'completed' | 'failed' | string
  started_at: string
  completed_at: string
  duration_ms: number
  version?: string
  operating_mode: 'host' | 'gateway'
  tests_checked: number
  clean_count: number
  signal_count: number
  incomplete_count: number
  output_bytes: number
  notice?: string
  error_code?: string
  error_message?: string
}

export interface ChkrootkitRun {
  summary: ChkrootkitScanSummary
  findings: ChkrootkitFinding[]
}

export interface ChkrootkitOverview {
  runtime: ChkrootkitRuntimeStatus
  scan_state: ChkrootkitScanState
  active?: ChkrootkitScanSummary
  latest?: ChkrootkitScanSummary
}

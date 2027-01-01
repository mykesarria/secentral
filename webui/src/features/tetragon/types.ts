export type TetragonTab = 'overview' | 'events' | 'integrity' | 'policies' | 'scope'

export type TetragonMode = 'host' | 'gateway'

export type TetragonCategory =
  | 'all'
  | 'process'
  | 'file'
  | 'privilege'
  | 'ebpf'
  | 'network'
  | 'other'

export type TetragonEventCategory = Exclude<TetragonCategory, 'all' | 'other'>

// ── Runtime / API types ──────────────────────────────────────────────────────

export interface TetragonCompatibilityCheck {
  id: string
  label: string
  status: 'pass' | 'warning' | 'fail' | 'unknown'
  detail: string
}

export interface TetragonRuntime {
  installed: boolean
  version?: string
  service_status: string
  service_enabled: boolean
  socket_available: boolean
  event_log_ready: boolean
  event_log_bytes: number
  operating_mode: TetragonMode
  observed_at: string
}

export interface TetragonOverview {
  runtime: TetragonRuntime
  compatibility: TetragonCompatibilityCheck[]
  policies: TetragonPolicyStatus[]
  tetra_available: boolean
  warnings: string[]
}

export interface TetragonPolicyStatus {
  id: string
  title: string
  mode: 'observability'
  enabled: boolean
  managed: boolean
  drifted: boolean
  restart_required: boolean
  detail: string
}

export interface TetragonPolicyUpdateResult {
  policy: TetragonPolicyStatus
  restarted: boolean
  observed_at: string
}

export interface TetragonProbeCommand {
  available: boolean
  success: boolean
  output: string[]
}

export interface TetragonProbeResult {
  config: TetragonProbeCommand
  runtime?: TetragonProbeCommand
  observed_at: string
}

export interface TetragonEvent {
  timestamp: string
  category: Exclude<TetragonCategory, 'all'>
  event_type: string
  process?: string
  pid?: number
  uid?: number
  detail?: string
}

export interface TetragonEventPage {
  generated_at: string
  since_minutes: number
  limit: number
  log_available: boolean
  log_bytes: number
  warning?: string
  events: TetragonEvent[]
}

export interface TetragonEventQuery {
  since_minutes: number
  limit: number
  category?: string
}

// ── Catalog / static UI types ────────────────────────────────────────────────

export interface TetragonModeDescription {
  title: string
  summary: string
  coverage: string[]
  boundary: string
}

export interface TetragonCoverageArea {
  key: TetragonEventCategory
  label: string
  description: string
  signal: string
}

export interface TetragonIntegrityTarget {
  path: string
  purpose: string
  event: string
}

export interface TetragonManagedPolicy {
  id: string
  title: string
  description: string
  mode: 'observability'
}

export interface TetragonScopeItem {
  title: string
  description: string
  marker: string
}

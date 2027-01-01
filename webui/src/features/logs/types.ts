export type AuditLevel = 'error' | 'warning' | 'info' | 'debug'
export type AuditSource = 'panel' | 'journal'
export type AuditOutcome = 'success' | 'denied' | 'failure'
export type AuditService =
  | 'manager'
  | 'netdaemon'
  | 'nftables'
  | 'unbound'
  | 'suricata'
  | 'dhcp'
  | 'system'

export interface AuditEvent {
  id: string
  timestamp: string
  requestId?: string
  source: AuditSource
  level: AuditLevel
  service: AuditService
  unit?: string
  category: 'command' | 'service'
  action?: string
  targetType?: string
  targetId?: string
  actor?: string
  clientIp?: string
  outcome?: AuditOutcome
  integrity?: string
  message: string
  pid?: number
  details?: Record<string, unknown>
}

export interface AuditServiceStatus {
  id: Exclude<AuditService, 'system'>
  name: string
  description: string
  unit: string
  status: string
  unitType?: string
  subState?: string
  detail?: string
  pid: number
  cpu: string
  memory: string
  uptime: string
  canRestart: boolean
  canStop: boolean
}

export interface AuditSourceStatus {
  available: boolean
  warning?: string
}

export interface AuditOverview {
  generatedAt: string
  events: AuditEvent[]
  services: AuditServiceStatus[]
  summary: {
    totalEvents: number
    errors: number
    warnings: number
    panelActions: number
    servicesActive: number
    servicesTotal: number
  }
  integrity: {
    verified: boolean
    checked: number
    brokenAt?: number
  }
  sources: Record<'panel' | 'journal' | 'services' | 'integrity', AuditSourceStatus>
}

export interface AuditQuery {
  source: 'all' | AuditSource
  service: 'all' | Exclude<AuditService, 'system'>
  level: 'all' | AuditLevel
  minutes: number
  limit: number
  search: string
}

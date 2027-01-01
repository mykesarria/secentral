export type SecurityFindingSource = 'lynis' | 'chkrootkit' | 'suricata'
export type SecurityFindingClass = 'posture' | 'compromise_indicator' | 'network_alert'
export type SecurityFindingSeverity = 'high' | 'medium' | 'low' | 'info'
export type SecurityFindingStatus = 'review_required' | 'advisory' | 'incomplete' | 'detected' | 'blocked'

export interface SecurityFinding {
  id: string
  source: SecurityFindingSource
  class: SecurityFindingClass
  severity: SecurityFindingSeverity
  status: SecurityFindingStatus
  category?: string
  title: string
  description?: string
  resource?: string
  recommendation?: string
  observed_at: string
  scope: 'local_host' | 'network'
  source_ref: string
}

export interface SecurityFindingPage {
  since: string
  until: string
  limit: number
  findings: SecurityFinding[]
  truncated: boolean
  source_errors?: Record<string, string>
  generated_at: string
}

export interface SecurityFindingFilters {
  source: 'all' | SecurityFindingSource
  class: 'all' | SecurityFindingClass
  severity: 'all' | SecurityFindingSeverity
  status: 'all' | SecurityFindingStatus
  search: string
  hours: 24 | 168 | 720
}

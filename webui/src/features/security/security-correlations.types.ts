export type SecurityCorrelationKind = 'network_activity' | 'host_risk_context'
export type SecurityCorrelationSeverity = 'high' | 'medium' | 'low' | 'info'
export type SecurityCorrelationConfidence = 'high' | 'medium' | 'low'
export type SecurityCorrelationStatus = 'review_required' | 'contained'

export interface SecurityCorrelationEntity {
  type: string
  value: string
}

export interface SecurityCorrelationEvidence {
  source: string
  type: string
  observed_at: string
  title: string
  resource?: string
  source_ref: string
}

export interface SecurityCorrelation {
  id: string
  kind: SecurityCorrelationKind
  severity: SecurityCorrelationSeverity
  confidence: SecurityCorrelationConfidence
  status: SecurityCorrelationStatus
  title: string
  summary: string
  scope: 'local_host' | 'network'
  first_seen: string
  last_seen: string
  entities: SecurityCorrelationEntity[]
  evidence: SecurityCorrelationEvidence[]
  rationale: string[]
  recommendation: string
}

export interface SecurityCorrelationPage {
  since: string
  until: string
  limit: number
  correlations: SecurityCorrelation[]
  truncated: boolean
  source_errors?: Record<string, string>
  generated_at: string
}

export interface SecurityCorrelationFilters {
  kind: 'all' | SecurityCorrelationKind
  severity: 'all' | SecurityCorrelationSeverity
  confidence: 'all' | SecurityCorrelationConfidence
  status: 'all' | SecurityCorrelationStatus
  search: string
  hours: 24 | 168 | 720
}

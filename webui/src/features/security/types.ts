export type SecuritySection = 'overview' | 'findings' | 'correlations' | 'tetragon' | 'lynis' | 'chkrootkit'

export type SecuritySourceId = 'tetragon' | 'lynis' | 'chkrootkit' | 'suricata' | 'firewall' | 'dns'
export type SecurityTone = 'ok' | 'warn' | 'danger' | 'muted'

export interface SecuritySourceSummary {
  id: SecuritySourceId
  label: string
  layer: string
  status: string
  tone: SecurityTone
  detail: string
  primaryMetric: string
  secondaryMetric: string
  available: boolean
}

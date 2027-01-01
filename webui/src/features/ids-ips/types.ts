export type IdsMode = 'ids' | 'ips'
export type IdsProfile = 'essential' | 'balanced' | 'strict' | 'custom'
export type IdsTab = 'overview' | 'config' | 'rules' | 'alerts'
export type IdsAlertTimeRange = '15' | '60' | '360' | '1440' | '10080' | 'custom'

export interface IdsConfig {
  mode: IdsMode
  profile: IdsProfile
  interface: string
  home_networks: string[]
  max_pending: number
  autostart: boolean
}

export interface IdsAlert {
  timestamp: string
  signature_id: number
  signature: string
  category: string
  severity: number
  action: 'allowed' | 'blocked'
  source_ip: string
  source_port?: number
  dest_ip: string
  dest_port?: number
  protocol: string
  app_protocol?: string
  interface?: string
}

export interface IdsAlertQuery {
	timeRange: IdsAlertTimeRange
	customFrom: string
	customTo: string
	page: number
	limit: number
	severity?: string
	action?: string
	search?: string
}

export interface IdsAlertPage {
	since: string
	until: string
	total: number
	period_total: number
	period_blocked: number
	period_alerted: number
	limit: number
	offset: number
	alerts: IdsAlert[]
	files_read: number
}

export interface IdsRuleSource {
  id: string
  name: string
  description: string
  license: string
  enabled: boolean
  last_updated?: string
  last_error?: string
}

export interface IdsRuntime {
  installed: boolean
  version?: string
  nfq_supported: boolean
  service_status: string
  config_valid: boolean
  config_error?: string
  rule_count: number
  blocking_rule_count: number
  alert_count: number
  blocked_count: number
  alerts_today: number
  alerts: IdsAlert[]
  operating_mode: 'host' | 'gateway'
  interfaces: string[]
  observed_at: string
}

export interface IdsOverview {
  config: IdsConfig
  runtime: IdsRuntime
  sources: IdsRuleSource[]
  warnings: string[]
  runtime_available: boolean
}

export interface IdsRulesUpdateResult {
  rule_count: number
  blocking_rule_count: number
  updated_at: string
  output?: string
  warnings?: string[]
}

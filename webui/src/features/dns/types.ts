export type DnsTab = 'overview' | 'config' | 'filters'
export type DnsOverrideType = 'white' | 'black'
export type DnsEventFilter = 'all' | 'blocked' | 'allowed'
export type DnsBlocklistFormat =
  | 'auto'
  | 'unbound'
  | 'rpz'
  | 'domains'
  | 'domains_wildcard'
  | 'hosts'
  | 'ublock'
  | 'adguard'
  | 'regex'
export type DnsUpstreamProfile =
  | 'quad9-cf'
  | 'quad9'
  | 'cf'
  | 'google'
  | 'opendns'
  | 'adguard'
  | 'dnscrypt'
  | 'custom'
export type ToastType = 'ok' | 'warn' | 'info'
export type ServiceAction = 'start' | 'stop' | 'reload'

export interface DnsGlobalConfig {
  dns_upstream_profile: DnsUpstreamProfile
  dns_upstream_custom: string
  local_domain: string
  domain_forward: string
  dnssec_enabled: boolean
  dot_lan_enabled: boolean
  block_dns_bypass: boolean
  qname_protections: boolean
  prefetch_enabled: boolean
  serve_expired: boolean
  cache_min_ttl: number
  cache_max_ttl: number
  hide_identity: boolean
}

export interface DnsStats {
  available: boolean
  queriesTotal: number
  cacheHits: number
  cacheMisses: number
  hitRatePct: number
  queriesBlocked: number
  queriesAllowed: number
  policyDomains: number
}

export interface DnsCacheEntry {
  domain: string
  type: string
}

export interface DnsEvent {
  clientIP: string
  domain: string
  queryType: number
  responseCode: number
  blocked: boolean
  action: string
  transport: string
  observedAt: string
}

export interface DnsEventSnapshot {
  available: boolean
  running: boolean
  streams: number
  source: string
  events: DnsEvent[]
}

export interface DnsUpstreamConfig {
  profile: DnsUpstreamProfile
  custom: string
}

export interface DnsOverride {
  id: string
  domain: string
  type: DnsOverrideType
  createdAt: string
  createdBy: string
}

export interface DnsBlocklist {
  id: string
  name: string
  url: string
  category: 'dns'
  description: string
  format: string
  enabled: boolean
  lastFetched: string
  entryCount: number
}

export interface DnsStatusPresentation {
  label: string
  note: string
  className: string
}

export interface DnsBlocklistPayload {
  name: string
  url: string
  category: 'dns'
  format: DnsBlocklistFormat
}

export interface DnsBlocklistUpdateSummary {
  warnings: string[]
  cachedResults: Record<string, number>
}

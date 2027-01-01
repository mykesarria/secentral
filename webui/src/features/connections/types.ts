export type OperatingMode = 'host' | 'gateway'

export type ConnectionTimeRange =
  | 'live'
  | '15'
  | '60'
  | '360'
  | '1440'
  | '10080'
  | 'custom'

export type ConnectionSort =
  | 'recent'
  | 'oldest'
  | 'bytes'
  | 'rate'
  | 'duration'
  | 'domain'
  | 'client'
  | 'remote'

export type ConnectionBlockKind = 'dns' | 'ip' | 'flow'
export type ToastType = 'ok' | 'warn' | 'info'
export type ConnectionRecordType = 'connection' | 'firewall_event'

export interface RawFirewallEvent {
  id?: string
  sequence?: number
  mode?: string
  direction?: string
  family?: string
  protocol?: string
  src?: string
  dst?: string
  src_port?: string | number
  dst_port?: string | number
  client_ip?: string
  client_port?: string | number
  remote_ip?: string
  remote_port?: string | number
  service_port?: string | number
  input_interface?: string
  output_interface?: string
  chain?: string
  action?: string
  rule_id?: string
  rule_name?: string
  reason?: string
  kind?: string
  label?: string
  tcp_flags?: string
  icmp_type?: number
  icmp_code?: number
  first_seen?: string
  last_seen?: string
  count?: number
  bytes?: number
}

export interface FirewallEventSnapshot {
  running?: boolean
  last_error?: string
  dropped?: number
  events?: RawFirewallEvent[]
}

export interface RawConnection {
  id?: string | number
  mode?: string
  direction?: string
  protocol?: string
  src?: string
  dst?: string
  src_port?: string | number
  dst_port?: string | number
  reply_src?: string
  reply_dst?: string
  reply_src_port?: string | number
  reply_dst_port?: string | number
  client_ip?: string
  client_port?: string | number
  remote_ip?: string
  remote_port?: string | number
  service_port?: string | number
  state?: string
  ttl?: number
  bytes_up?: number
  bytes_dn?: number
  packets_up?: number
  packets_dn?: number
  rate_up_bps?: number
  rate_dn_bps?: number
  nat?: boolean
  dns_flow?: boolean
  domain?: string
  dst_host?: string
  dns_aliases?: string[]
  dns_query_type?: string
  dns_source?: string
  dns_confidence?: string
  dns_observed_at?: string
  remote_host?: string
  remote_host_source?: string
  remote_host_confidence?: string
  remote_host_observed_at?: string
  service?: string
  policy_status?: string
  policy_source?: string
  policy_name?: string
  policy_action?: string
  observed_at?: string
  ts?: string
  first_seen?: string
  last_seen?: string
  duration_seconds?: number
  process_pid?: number
  process_uid?: number
  process_name?: string
  process_user?: string
  local_host?: string
}

export interface Connection {
  record_type: ConnectionRecordType
  id: string
  mode: OperatingMode
  direction: string
  protocol: string
  src: string
  dst: string
  src_port: string
  dst_port: string
  reply_src: string
  reply_dst: string
  reply_src_port: string
  reply_dst_port: string
  client_ip: string
  client_port: string
  remote_ip: string
  remote_port: string
  service_port: string
  state: string
  ttl: number
  bytes_up: number
  bytes_dn: number
  packets_up: number
  packets_dn: number
  rate_up_bps: number
  rate_dn_bps: number
  nat: boolean
  dns_flow: boolean
  domain: string
  dns_aliases: string[]
  dns_query_type: string
  dns_source: string
  dns_confidence: string
  dns_observed_at: string
  remote_host: string
  remote_host_source: string
  remote_host_confidence: string
  remote_host_observed_at: string
  service: string
  policy_status: string
  policy_source: string
  policy_name: string
  policy_action: string
  first_seen: string
  last_seen: string
  duration_seconds: number
  process_pid: number
  process_uid: number
  process_name: string
  process_user: string
  local_host: string
  event_kind: string
  event_label: string
  event_action: string
  event_reason: string
  event_rule_id: string
  event_rule_name: string
  event_chain: string
  event_input_interface: string
  event_output_interface: string
  event_count: number
  event_bytes: number
  event_tcp_flags: string
  event_icmp_type: number
  event_icmp_code: number
}

export interface DNSCorrelationInfo {
  accuracy_note?: string
  dnstap_enabled?: boolean
  dnstap_running?: boolean
  dnstap_streams?: number
  dnstap_entries?: number
  dnstap_last_error?: string
  unbound_entries?: number
  last_unbound_refresh?: string
  last_unbound_attempt?: string
  unbound_last_error?: string
  anti_bypass_configured?: boolean
  anti_bypass_ready?: boolean
  anti_bypass_error?: string
}

export interface ConnectionSnapshot {
  mode?: string
  host_interface?: string
  wan_interface?: string
  lan_interface?: string
  lan_interfaces?: string[]
  lan_prefixes?: string[]
  classification_ready?: boolean
  classification_warning?: string
  dns_anti_bypass_ready?: boolean
  dns_anti_bypass_error?: string
  generated_at?: string
  accounting_enabled?: boolean
  connections?: RawConnection[]
  firewall_events?: FirewallEventSnapshot
  dns_correlation?: DNSCorrelationInfo
  history?: boolean
  from?: string
  to?: string
  order?: string
}

export interface ConnectionTimelinePoint {
  timestamp: string
  total: number
  tcp: number
  udp: number
  icmp: number
  other_protocol: number
  inbound: number
  outbound: number
  other_direction: number
  service_https: number
  service_http: number
  service_dns: number
  service_ssh: number
  service_ntp: number
  service_quic: number
  service_icmp: number
  service_other: number
  established: number
  syn_sent: number
  syn_recv: number
  time_wait: number
  close_wait: number
  other_tcp_state: number
}

export interface ConnectionTopItem {
  domain: string
  remote_ip: string
  service: string
  count: number
  bytes: number
}

export interface ConnectionTimelineResponse {
  from: string
  to: string
  bucket_seconds: number
  points: ConnectionTimelinePoint[]
  top_connections: ConnectionTopItem[]
}

export interface ConnectionChartLegendItem {
  key: string
  label: string
  color: string
  value: number
  visible: boolean
}

export interface ConnectionFilters {
  source: '' | ConnectionRecordType
  search: string
  proto: string
  direction: string
  state: string
  client: string
  remotePort: string
  domainOnly: boolean
  showLocal: boolean
  sort: ConnectionSort
  limit: number
  timeRange: ConnectionTimeRange
  customFrom: string
  customTo: string
}

export interface ConnectionStats {
  total: number
  domain: number
  blocked: number
  outbound: number
  inbound: number
  tcp: number
  udp: number
  firewallEvents: number
}

export interface FilterPill {
  key: string
  label: string
  removable: boolean
}

export interface ConnectionDetailItem {
  label: string
  value: string
  mono?: boolean
}

export interface ConnectionDetailSection {
  title: string
  items: ConnectionDetailItem[]
}

export interface FirewallRulePayload {
  priority: number
  name: string
  description: string
  chain: string
  family: 'ipv4' | 'ipv6'
  protocol: string
  src_addr: string
  dst_addr: string
  src_port: string
  dst_port: string
  action: 'drop'
  enabled: boolean
}

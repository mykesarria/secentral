export type FirewallChain = 'input' | 'forward' | 'output'
export type FirewallFamily = 'any' | 'ipv4' | 'ipv6'
export type FirewallProtocol = 'tcp' | 'udp' | 'tcp/udp' | 'icmp' | 'any'
export type FirewallAction = 'pass' | 'drop' | 'reject'
export type ToastType = 'ok' | 'warn' | 'info'

export interface FirewallRule {
  id: string
  priority: number
  name: string
  description: string
  chain: FirewallChain
  family: FirewallFamily
  protocol: string
  src_addr: string
  dst_addr: string
  src_port: string
  dst_port: string
  action: string
  enabled: boolean
  created_at: string
  updated_at: string
  created_by: string
  system_match: string
}

export interface FirewallRulePayload {
  priority?: number
  name: string
  description: string
  chain: FirewallChain
  family: FirewallFamily
  protocol: FirewallProtocol
  src_addr: string
  dst_addr: string
  src_port: string
  dst_port: string
  action: FirewallAction
  enabled: boolean
}

export interface FirewallRuleForm {
  name: string
  description: string
  chain: FirewallChain
  family: FirewallFamily
  protocol: FirewallProtocol
  srcAddr: string
  dstAddr: string
  dstPort: string
  action: FirewallAction
}

export interface FirewallPendingChange {
  id: string
  operation: string
  expires_at: string
  timeout_seconds: number
}

export interface FirewallWriteResult {
  rule?: FirewallRule
  warning?: string
  pending?: FirewallPendingChange
}

export type FirewallRuntimeState = 'active' | 'inactive' | 'safe_mode' | 'unknown'

export interface FirewallRuntimeStatus {
  status: FirewallRuntimeState
  version: string
  table: string
  backend: string
  mode: 'host' | 'gateway' | ''
  configured_rules: number
  enabled_rules: number
  disabled_rules: number
  applied_policies: number
  desired_signature: string
  applied_signature: string
  synchronized: boolean
  last_applied_at: string
  warning?: string
}

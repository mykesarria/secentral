export type NatProtocol = 'tcp' | 'udp'
export type ToastType = 'ok' | 'warn'

export interface NatRule {
  id: string
  name: string
  protocol: NatProtocol
  interface: string
  ext_port: string
  int_ip: string
  int_port: string
  enabled: boolean
  created_at: string
  created_by: string
}

export interface NatRulePayload {
  name: string
  protocol: NatProtocol
  interface: string
  ext_port: string
  int_ip: string
  int_port: string
  enabled: boolean
}

export interface NatRuleForm {
  name: string
  protocol: NatProtocol
  interfaceName: string
  externalPort: string
  internalPort: string
  internalIP: string
}

export interface NatRuntimeStatus {
  mode: 'host' | 'gateway' | ''
  ipv4_only: boolean
  enabled_rules: number
  applied_rules: number
  desired_signature: string
  applied_signature: string
  synchronized: boolean
  last_applied_at: string
  warning?: string
}

export interface NatRulesResult {
  rules: NatRule[]
  runtime: NatRuntimeStatus
}

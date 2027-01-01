import type { NatProtocol, NatRule } from './types'

function text(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback
}

function protocol(value: unknown): NatProtocol {
  return text(value, 'tcp').toLowerCase() === 'udp' ? 'udp' : 'tcp'
}

export function normalizeNatRule(value: unknown): NatRule {
  const rule =
    value && typeof value === 'object'
      ? (value as Record<string, unknown>)
      : {}

  return {
    id: text(rule.id),
    name: text(rule.name),
    protocol: protocol(rule.protocol),
    interface: text(rule.interface),
    ext_port: text(rule.ext_port),
    int_ip: text(rule.int_ip),
    int_port: text(rule.int_port),
    enabled: typeof rule.enabled === 'boolean' ? rule.enabled : true,
    created_at: text(rule.created_at),
    created_by: text(rule.created_by),
  }
}

export function protocolsInUse(rules: NatRule[]): string {
  const protocols = [
    ...new Set(rules.map((rule) => rule.protocol.toUpperCase())),
  ]
  return protocols.join(', ') || '—'
}

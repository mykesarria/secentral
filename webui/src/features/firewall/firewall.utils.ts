import type {
  FirewallAction,
  FirewallChain,
  FirewallFamily,
  FirewallProtocol,
  FirewallRule,
  FirewallRulePayload,
} from './types'

const chains = new Set<FirewallChain>(['input', 'forward', 'output'])
const families = new Set<FirewallFamily>(['any', 'ipv4', 'ipv6'])
const protocols = new Set<FirewallProtocol>([
  'tcp',
  'udp',
  'tcp/udp',
  'icmp',
  'any',
])
const actions = new Set<FirewallAction>(['pass', 'drop', 'reject'])

function text(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback
}

function bool(value: unknown, fallback = false): boolean {
  return typeof value === 'boolean' ? value : fallback
}

function number(value: unknown, fallback = 100): number {
  return typeof value === 'number' && Number.isFinite(value)
    ? value
    : fallback
}

function chain(value: unknown): FirewallChain {
  const normalized = text(value, 'input').toLowerCase() as FirewallChain
  return chains.has(normalized) ? normalized : 'input'
}

export function family(value: unknown): FirewallFamily {
  const normalized = text(value, 'any').toLowerCase() as FirewallFamily
  return families.has(normalized) ? normalized : 'any'
}

export function protocol(value: unknown): FirewallProtocol {
  const normalized = text(value, 'any').toLowerCase() as FirewallProtocol
  return protocols.has(normalized) ? normalized : 'any'
}

export function action(value: unknown): FirewallAction {
  const normalized = text(value, 'drop').toLowerCase() as FirewallAction
  return actions.has(normalized) ? normalized : 'drop'
}

export function normalizeFirewallRule(value: unknown): FirewallRule {
  const rule =
    value && typeof value === 'object'
      ? (value as Record<string, unknown>)
      : {}

  return {
    id: text(rule.id),
    priority: number(rule.priority),
    name: text(rule.name),
    description: text(rule.description),
    chain: chain(rule.chain),
    family: family(rule.family),
    protocol: text(rule.protocol, 'any').toLowerCase(),
    src_addr: text(rule.src_addr, 'any') || 'any',
    dst_addr: text(rule.dst_addr, 'any') || 'any',
    src_port: text(rule.src_port),
    dst_port: text(rule.dst_port),
    action: text(rule.action, 'drop').toLowerCase(),
    enabled: bool(rule.enabled, true),
    created_at: text(rule.created_at),
    updated_at: text(rule.updated_at),
    created_by: text(rule.created_by),
    system_match: text(rule.system_match),
  }
}

export function normalizePortExpression(value: string): string {
  if (!value || value === 'any') return value
  return value
    .split(',')
    .map((part) => part.trim())
    .join(',')
}

export function rulePayload(
  rule: FirewallRule,
  enabled = rule.enabled,
): FirewallRulePayload {
  return {
    priority: rule.priority,
    name: rule.name,
    description: rule.description,
    chain: rule.chain,
    family: family(rule.family),
    protocol: protocol(rule.protocol),
    src_addr: rule.src_addr || 'any',
    dst_addr: rule.dst_addr || 'any',
    src_port: normalizePortExpression(rule.src_port),
    dst_port: normalizePortExpression(rule.dst_port),
    action: action(rule.action),
    enabled,
  }
}

export function ruleMatchesSearch(
  rule: FirewallRule,
  query: string,
): boolean {
  const normalized = query.toLowerCase().trim()
  if (!normalized) return true

  return [
    rule.name,
    rule.description,
    rule.src_addr,
    rule.dst_addr,
    rule.src_port,
    rule.dst_port,
    rule.protocol,
    rule.family,
    rule.action,
    rule.created_by,
  ]
    .join(' ')
    .toLowerCase()
    .includes(normalized)
}

export function isProtectedSystemRule(rule: FirewallRule): boolean {
  return rule.system_match === 'loopback' || rule.system_match === 'established_related'
}

export function policyForChain(chainValue: FirewallChain): {
  label: string
  badge: string
  badgeClass: string
} {
  if (chainValue === 'output') {
    return {
      label: 'Política Padrão de Saída:',
      badge: 'PERMITIR',
      badgeClass: 'badge-pass',
    }
  }
  if (chainValue === 'forward') {
    return {
      label: 'Política Padrão de Encaminhamento:',
      badge: 'BLOQUEAR',
      badgeClass: 'badge-drop',
    }
  }
  return {
    label: 'Política Padrão de Entrada:',
    badge: 'BLOQUEAR',
    badgeClass: 'badge-drop',
  }
}

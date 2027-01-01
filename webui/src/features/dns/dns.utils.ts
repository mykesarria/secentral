import type {
  DnsBlocklist,
  DnsCacheEntry,
  DnsEventSnapshot,
  DnsGlobalConfig,
  DnsOverride,
  DnsOverrideType,
  DnsStats,
  DnsStatusPresentation,
  DnsUpstreamConfig,
  DnsUpstreamProfile,
} from './types'

const upstreamProfiles = new Set<DnsUpstreamProfile>([
  'quad9-cf',
  'quad9',
  'cf',
  'google',
  'opendns',
  'adguard',
  'dnscrypt',
  'custom',
])

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object'
    ? (value as Record<string, unknown>)
    : {}
}

function text(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback
}

function finiteNumber(value: unknown): number {
  const parsed = typeof value === 'number' ? value : Number(value)
  return Number.isFinite(parsed) ? parsed : 0
}

function boolean(value: unknown): boolean {
  return value === true
}

function overrideType(value: unknown): DnsOverrideType | undefined {
  return value === 'white' || value === 'black' ? value : undefined
}

function upstreamProfile(value: unknown): DnsUpstreamProfile {
  const candidate = text(value, 'quad9-cf') as DnsUpstreamProfile
  return upstreamProfiles.has(candidate) ? candidate : 'quad9-cf'
}

export function normalizeDnsStatus(value: unknown): string {
  const payload = record(value)
  return text(payload.status, 'unknown').trim().toLowerCase() || 'unknown'
}

export function normalizeDnsStats(value: unknown): DnsStats {
  const payload = record(value)
  return {
    available: boolean(payload.available),
    queriesTotal: finiteNumber(payload.queries_total),
    cacheHits: finiteNumber(payload.cache_hits),
    cacheMisses: finiteNumber(payload.cache_misses),
    hitRatePct: finiteNumber(payload.hit_rate_pct),
    queriesBlocked: finiteNumber(
      payload.blocked ?? payload.domains_blocked,
    ),
    queriesAllowed: finiteNumber(payload.allowed),
    policyDomains: finiteNumber(
      payload.policy_domains ?? payload.domains_blocked,
    ),
  }
}

export function normalizeDnsCache(value: unknown): DnsCacheEntry[] {
  const payload = record(value)
  const entries = Array.isArray(payload.cache) ? payload.cache : []
  const seen = new Set<string>()
  const normalized: DnsCacheEntry[] = []

  for (const candidate of entries) {
    const entry = record(candidate)
    const domain = text(entry.domain).trim()
    const type = text(entry.type).trim()
    if (!domain || !type || seen.has(domain)) continue

    seen.add(domain)
    normalized.push({ domain, type })
    if (normalized.length >= 25) break
  }

  return normalized
}

export function normalizeDnsEvents(value: unknown): DnsEventSnapshot {
  const payload = record(value)
  const candidates = Array.isArray(payload.events) ? payload.events : []
  const events = candidates.flatMap((candidate) => {
    const event = record(candidate)
    const domain = text(event.domain).trim()
    const observedAt = text(event.observed_at)
    if (!domain || !observedAt) return []
    return [{
      clientIP: text(event.client_ip, '—'),
      domain,
      queryType: finiteNumber(event.query_type),
      responseCode: finiteNumber(event.response_code),
      blocked: boolean(event.blocked),
      action: text(event.action, 'allowed'),
      transport: text(event.transport, 'unknown'),
      observedAt,
    }]
  })

  return {
    available: boolean(payload.available),
    running: boolean(payload.running),
    streams: finiteNumber(payload.streams),
    source: text(payload.source, 'dnstap-rpz-ra'),
    events,
  }
}

export function formatDnsEventTime(value: string): string {
  const parsed = new Date(value)
  if (Number.isNaN(parsed.getTime())) return '—'
  return parsed.toLocaleString('pt-BR', {
    day: '2-digit',
    month: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  })
}

export function normalizeDnsUpstream(value: unknown): DnsUpstreamConfig {
  const payload = record(value)
  return {
    profile: upstreamProfile(payload.dns_upstream_profile),
    custom: text(payload.dns_upstream_custom),
  }
}

export function normalizeDnsGlobalConfig(value: unknown): DnsGlobalConfig {
  const payload = record(value)
  const minTTL = finiteNumber(payload.cache_min_ttl)
  const maxTTL = finiteNumber(payload.cache_max_ttl)
  return {
    dns_upstream_profile: upstreamProfile(payload.dns_upstream_profile),
    dns_upstream_custom: text(payload.dns_upstream_custom),
    local_domain: text(payload.local_domain),
    domain_forward: text(payload.domain_forward),
    dnssec_enabled: boolean(payload.dnssec_enabled),
    dot_lan_enabled: boolean(payload.dot_lan_enabled),
    block_dns_bypass: boolean(payload.block_dns_bypass),
    qname_protections: payload.qname_protections !== false,
    prefetch_enabled: payload.prefetch_enabled !== false,
    serve_expired: boolean(payload.serve_expired),
    cache_min_ttl: minTTL > 0 ? minTTL : 60,
    cache_max_ttl: maxTTL > 0 ? maxTTL : 86400,
    hide_identity: payload.hide_identity !== false,
  }
}

export function normalizeDnsOverrides(value: unknown): DnsOverride[] {
  if (!Array.isArray(value)) return []

  return value.flatMap((candidate) => {
    const override = record(candidate)
    const type = overrideType(override.type)
    const id = text(override.id)
    const domain = text(override.domain).trim()
    if (!type || !id || !domain) return []

    return [{
      id,
      domain,
      type,
      createdAt: text(override.created_at),
      createdBy: text(override.created_by),
    }]
  })
}

export function normalizeDnsBlocklists(value: unknown): DnsBlocklist[] {
  const payload = record(value)
  const lists = Array.isArray(payload.blocklists) ? payload.blocklists : []

  return lists.flatMap((candidate) => {
    const blocklist = record(candidate)
    const id = text(blocklist.id)
    const url = text(blocklist.url)
    if (!id || !url || text(blocklist.category, 'dns') !== 'dns') return []

    return [{
      id,
      name: text(blocklist.name, 'Blocklist DNS'),
      url,
      category: 'dns' as const,
      description: text(blocklist.description),
      format: text(blocklist.format, 'auto'),
      enabled:
        typeof blocklist.enabled === 'boolean' ? blocklist.enabled : true,
      lastFetched: text(blocklist.last_fetched),
      entryCount: finiteNumber(blocklist.entry_count),
    }]
  })
}

export function statusPresentation(status: string): DnsStatusPresentation {
  switch (status) {
    case 'active':
      return {
        label: 'ATIVO',
        note: 'Unbound está em execução e resolvendo queries DNS.',
        className: 'dns-status-active',
      }
    case 'inactive':
      return {
        label: 'INATIVO',
        note: 'Unbound está parado. Clique em "Iniciar Unbound" para ativá-lo.',
        className: 'dns-status-inactive',
      }
    case 'masked':
      return {
        label: 'MASCARADO',
        note: 'Unbound está mascarado (instalação padrão). Ao clicar em "Iniciar", ele será desmascarado, habilitado e iniciado automaticamente.',
        className: 'dns-status-masked',
      }
    case 'failed':
      return {
        label: 'FALHOU',
        note: 'Unbound falhou ao iniciar. Verifique: journalctl -u unbound',
        className: 'dns-status-failed',
      }
    case 'unknown':
      return {
        label: 'DESCONHECIDO',
        note: 'Não foi possível determinar o status do Unbound.',
        className: 'dns-status-unknown',
      }
    default:
      return {
        label: status.toUpperCase(),
        note: '',
        className: 'dns-status-inactive',
      }
  }
}

export function formatDnsNumber(value: number): string {
  return value.toLocaleString('pt-BR')
}

export function timeAgo(value: string): string {
  const timestamp = new Date(value).getTime()
  if (!Number.isFinite(timestamp)) return ''

  const elapsedMinutes = Math.max(
    0,
    Math.floor((Date.now() - timestamp) / 60_000),
  )
  if (elapsedMinutes < 1) return 'agora'
  if (elapsedMinutes < 60) return `há ${elapsedMinutes}m`

  const elapsedHours = Math.floor(elapsedMinutes / 60)
  if (elapsedHours < 24) return `há ${elapsedHours}h`
  return `há ${Math.floor(elapsedHours / 24)}d`
}

export function blocklistNameFromURL(value: string): string {
  try {
    const url = new URL(value)
    return `${url.hostname.replace(/^www\./, '')} List`
  } catch {
    return 'Custom Blocklist'
  }
}

import { apiFetch, responseErrorMessage } from '@/shared/api/http'
import type {
  SecurityFinding,
  SecurityFindingClass,
  SecurityFindingPage,
  SecurityFindingSeverity,
  SecurityFindingSource,
  SecurityFindingStatus,
  SecurityFindingFilters,
} from './security-findings.types'

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' ? value as Record<string, unknown> : {}
}
function text(value: unknown): string { return typeof value === 'string' ? value : '' }
function integer(value: unknown, fallback = 0): number {
  const parsed = typeof value === 'number' ? value : Number(value)
  return Number.isFinite(parsed) ? Math.trunc(parsed) : fallback
}

const sources = new Set<SecurityFindingSource>(['lynis', 'chkrootkit', 'suricata'])
const classes = new Set<SecurityFindingClass>(['posture', 'compromise_indicator', 'network_alert'])
const severities = new Set<SecurityFindingSeverity>(['high', 'medium', 'low', 'info'])
const statuses = new Set<SecurityFindingStatus>(['review_required', 'advisory', 'incomplete', 'detected', 'blocked'])

function finding(value: unknown): SecurityFinding | null {
  const data = record(value)
  const source = text(data.source) as SecurityFindingSource
  const findingClass = text(data.class) as SecurityFindingClass
  const severity = text(data.severity) as SecurityFindingSeverity
  const status = text(data.status) as SecurityFindingStatus
  const id = text(data.id)
  const title = text(data.title)
  const observedAt = text(data.observed_at)
  if (!id || !title || !observedAt || !sources.has(source) || !classes.has(findingClass) || !severities.has(severity) || !statuses.has(status)) return null
  return {
    id,
    source,
    class: findingClass,
    severity,
    status,
    category: text(data.category) || undefined,
    title,
    description: text(data.description) || undefined,
    resource: text(data.resource) || undefined,
    recommendation: text(data.recommendation) || undefined,
    observed_at: observedAt,
    scope: data.scope === 'network' ? 'network' : 'local_host',
    source_ref: text(data.source_ref),
  }
}

export async function fetchSecurityFindings(filters: SecurityFindingFilters, limit = 200): Promise<SecurityFindingPage> {
  const params = new URLSearchParams({
    source: filters.source,
    class: filters.class,
    severity: filters.severity,
    status: filters.status,
    limit: String(limit),
  })
  const until = new Date()
  const since = new Date(until.getTime() - filters.hours * 60 * 60 * 1000)
  params.set('from', since.toISOString())
  params.set('to', until.toISOString())
  if (filters.search.trim()) params.set('search', filters.search.trim())
  const response = await apiFetch(`/api/security/findings?${params.toString()}`)
  if (!response.ok) throw new Error(await responseErrorMessage(response, 'Não foi possível carregar os achados normalizados.'))
  const payload = record(await response.json())
  const sourceErrors = record(payload.source_errors)
  return {
    since: text(payload.since),
    until: text(payload.until),
    limit: Math.max(1, integer(payload.limit, limit)),
    findings: Array.isArray(payload.findings)
      ? payload.findings.map(finding).filter((item): item is SecurityFinding => item !== null)
      : [],
    truncated: Boolean(payload.truncated),
    source_errors: Object.keys(sourceErrors).length
      ? Object.fromEntries(Object.entries(sourceErrors).map(([key, value]) => [key, text(value)]).filter((entry) => entry[1]))
      : undefined,
    generated_at: text(payload.generated_at),
  }
}

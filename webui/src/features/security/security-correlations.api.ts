import { apiFetch, responseErrorMessage } from '@/shared/api/http'
import type {
  SecurityCorrelation,
  SecurityCorrelationConfidence,
  SecurityCorrelationEvidence,
  SecurityCorrelationFilters,
  SecurityCorrelationKind,
  SecurityCorrelationPage,
  SecurityCorrelationSeverity,
  SecurityCorrelationStatus,
} from './security-correlations.types'

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' ? value as Record<string, unknown> : {}
}
function text(value: unknown): string { return typeof value === 'string' ? value : '' }
function integer(value: unknown, fallback = 0): number {
  const parsed = typeof value === 'number' ? value : Number(value)
  return Number.isFinite(parsed) ? Math.trunc(parsed) : fallback
}

const kinds = new Set<SecurityCorrelationKind>(['network_activity', 'host_risk_context'])
const severities = new Set<SecurityCorrelationSeverity>(['high', 'medium', 'low', 'info'])
const confidences = new Set<SecurityCorrelationConfidence>(['high', 'medium', 'low'])
const statuses = new Set<SecurityCorrelationStatus>(['review_required', 'contained'])

function evidence(value: unknown): SecurityCorrelationEvidence | null {
  const data = record(value)
  const source = text(data.source)
  const type = text(data.type)
  const observedAt = text(data.observed_at)
  const title = text(data.title)
  const sourceRef = text(data.source_ref)
  if (!source || !type || !observedAt || !title || !sourceRef) return null
  return { source, type, observed_at: observedAt, title, resource: text(data.resource) || undefined, source_ref: sourceRef }
}

function correlation(value: unknown): SecurityCorrelation | null {
  const data = record(value)
  const kind = text(data.kind) as SecurityCorrelationKind
  const severity = text(data.severity) as SecurityCorrelationSeverity
  const confidence = text(data.confidence) as SecurityCorrelationConfidence
  const status = text(data.status) as SecurityCorrelationStatus
  const id = text(data.id)
  const title = text(data.title)
  const summary = text(data.summary)
  const firstSeen = text(data.first_seen)
  const lastSeen = text(data.last_seen)
  if (!id || !title || !summary || !firstSeen || !lastSeen || !kinds.has(kind) || !severities.has(severity) || !confidences.has(confidence) || !statuses.has(status)) return null
  const entities = Array.isArray(data.entities)
    ? data.entities.flatMap((item) => {
        const entity = record(item)
        const entityType = text(entity.type)
        const entityValue = text(entity.value)
        return entityType && entityValue ? [{ type: entityType, value: entityValue }] : []
      })
    : []
  const evidenceList = Array.isArray(data.evidence)
    ? data.evidence.map(evidence).filter((item): item is SecurityCorrelationEvidence => item !== null)
    : []
  if (evidenceList.length < 2) return null
  return {
    id, kind, severity, confidence, status, title, summary,
    scope: data.scope === 'network' ? 'network' : 'local_host',
    first_seen: firstSeen, last_seen: lastSeen, entities, evidence: evidenceList,
    rationale: Array.isArray(data.rationale) ? data.rationale.map(text).filter(Boolean) : [],
    recommendation: text(data.recommendation),
  }
}

export async function fetchSecurityCorrelations(filters: SecurityCorrelationFilters, limit = 100): Promise<SecurityCorrelationPage> {
  const until = new Date()
  const since = new Date(until.getTime() - filters.hours * 60 * 60 * 1000)
  const params = new URLSearchParams({
    from: since.toISOString(), to: until.toISOString(), kind: filters.kind,
    severity: filters.severity, confidence: filters.confidence, status: filters.status,
    limit: String(limit),
  })
  if (filters.search.trim()) params.set('search', filters.search.trim())
  const response = await apiFetch(`/api/security/correlations?${params.toString()}`)
  if (!response.ok) throw new Error(await responseErrorMessage(response, 'Não foi possível carregar as correlações.'))
  const payload = record(await response.json())
  const sourceErrors = record(payload.source_errors)
  return {
    since: text(payload.since), until: text(payload.until), limit: Math.max(1, integer(payload.limit, limit)),
    correlations: Array.isArray(payload.correlations)
      ? payload.correlations.map(correlation).filter((item): item is SecurityCorrelation => item !== null)
      : [],
    truncated: Boolean(payload.truncated),
    source_errors: Object.fromEntries(Object.entries(sourceErrors).map(([key, value]) => [key, text(value)]).filter((entry) => entry[1])),
    generated_at: text(payload.generated_at),
  }
}

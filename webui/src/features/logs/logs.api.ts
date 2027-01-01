import { apiFetch, responseErrorMessage } from '@/shared/api/http'

import type { AuditOverview, AuditQuery } from './types'

export async function fetchAuditOverview(
  query: AuditQuery,
  signal?: AbortSignal,
): Promise<AuditOverview> {
  const params = new URLSearchParams({
    source: query.source,
    service: query.service,
    level: query.level,
    minutes: String(query.minutes),
    limit: String(query.limit),
  })
  const search = query.search.trim()
  if (search) params.set('q', search)
  const response = await apiFetch(`/api/audit/overview?${params.toString()}`, { signal })
  if (!response.ok) {
    throw new Error(
      await responseErrorMessage(
        response,
        'Não foi possível carregar os eventos de auditoria.',
      ),
    )
  }
  return (await response.json()) as AuditOverview
}

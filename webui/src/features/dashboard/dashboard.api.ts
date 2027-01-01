import { apiFetch, responseErrorMessage } from '@/shared/api/http'

import {
  normalizeDashboardMetrics,
  normalizeDashboardTimeline,
  normalizeSystemUpdates,
} from './dashboard.utils'
import type {
  DashboardMetrics,
  DashboardTimelineQuery,
  DashboardTimelineResponse,
  SystemUpdates,
} from './types'

async function requireOK(
  response: Response,
  fallback: string,
): Promise<Response> {
  if (!response.ok) {
    throw new Error(await responseErrorMessage(response, fallback))
  }
  return response
}

export async function fetchDashboardMetrics(): Promise<DashboardMetrics> {
  const response = await requireOK(
    await apiFetch('/api/metrics'),
    'Não foi possível carregar as métricas do sistema.',
  )
  return normalizeDashboardMetrics(await response.json())
}

function appendTimelineRange(
  params: URLSearchParams,
  query: DashboardTimelineQuery,
) {
  if (query.timeRange === 'custom') {
    const from = new Date(query.customFrom)
    const to = new Date(query.customTo)
    if (
      Number.isNaN(from.getTime()) ||
      Number.isNaN(to.getTime()) ||
      from >= to
    ) {
      throw new Error(
        'Informe um período válido: a data inicial deve ser anterior à final.',
      )
    }
    params.set('from', from.toISOString())
    params.set('to', to.toISOString())
    return
  }
  params.set('minutes', query.timeRange)
}

export async function fetchDashboardTimeline(
  query: DashboardTimelineQuery,
): Promise<DashboardTimelineResponse> {
  const params = new URLSearchParams()
  appendTimelineRange(params, query)
  params.set('buckets', '60')
  const response = await requireOK(
    await apiFetch(`/api/dashboard/timeline?${params.toString()}`),
    'Não foi possível carregar o histórico do Dashboard.',
  )
  return normalizeDashboardTimeline(await response.json())
}

export async function fetchSystemUpdates(
  force = false,
): Promise<SystemUpdates> {
  const path = force ? '/api/system/updates/check' : '/api/system/updates'
  const response = await requireOK(
    await apiFetch(path, force ? { method: 'POST' } : undefined),
    'Não foi possível consultar as atualizações do sistema.',
  )
  return normalizeSystemUpdates(await response.json())
}

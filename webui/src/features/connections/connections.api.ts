import { apiFetch, responseErrorMessage } from '@/shared/api/http'

import type {
  ConnectionFilters,
  ConnectionSnapshot,
  ConnectionTimelineResponse,
  FirewallRulePayload,
} from './types'

function appendHistoryRange(
  params: URLSearchParams,
  filters: ConnectionFilters,
) {
  if (filters.timeRange === 'custom') {
    const from = new Date(filters.customFrom)
    const to = new Date(filters.customTo)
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
  } else {
    if (filters.timeRange === 'live') {
      throw new Error('A linha temporal histórica exige um período fechado.')
    }
    params.set('minutes', filters.timeRange)
  }
}

function historyURL(filters: ConnectionFilters): string {
  const params = new URLSearchParams()
  params.set('order', filters.sort === 'oldest' ? 'oldest' : 'newest')
  params.set('limit', '10000')
  appendHistoryRange(params, filters)

  return `/api/connections/history?${params.toString()}`
}

export async function fetchConnectionSnapshot(
  filters: ConnectionFilters,
): Promise<ConnectionSnapshot> {
  const path =
    filters.timeRange === 'live' ? '/api/connections' : historyURL(filters)
  const response = await apiFetch(path)
  if (!response.ok) {
    throw new Error(
      await responseErrorMessage(response, 'Falha ao carregar conexões.'),
    )
  }
  return (await response.json()) as ConnectionSnapshot
}

export async function fetchConnectionTimeline(
  filters: ConnectionFilters,
): Promise<ConnectionTimelineResponse> {
  const params = new URLSearchParams()
  appendHistoryRange(params, filters)
  params.set('buckets', '60')
  if (filters.proto) params.set('protocol', filters.proto)
  if (filters.direction) params.set('direction', filters.direction)
  if (filters.state) params.set('state', filters.state)
  if (filters.client) params.set('client', filters.client)
  if (filters.remotePort) params.set('remote_port', filters.remotePort)
  if (filters.search) params.set('search', filters.search)
  if (filters.domainOnly) params.set('domain_only', '1')
  if (filters.showLocal) params.set('include_local', '1')

  const response = await apiFetch(
    `/api/connections/timeline?${params.toString()}`,
  )
  if (!response.ok) {
    throw new Error(
      await responseErrorMessage(
        response,
        'Falha ao carregar a linha temporal das conexões.',
      ),
    )
  }
  return (await response.json()) as ConnectionTimelineResponse
}

async function postJSON(
  path: string,
  body: unknown,
  fallback: string,
): Promise<void> {
  const response = await apiFetch(path, {
    method: 'POST',
    body: JSON.stringify(body),
  })
  if (!response.ok) {
    throw new Error(await responseErrorMessage(response, fallback))
  }
}

export function createDNSBlock(domain: string): Promise<void> {
  return postJSON(
    '/api/dns/overrides',
    { domain, type: 'black' },
    'Não foi possível salvar a política DNS.',
  )
}

export function applyDNSBlocklists(): Promise<void> {
  return postJSON(
    '/api/blocklists/update?cache_only=1',
    undefined,
    'A política foi salva, mas o RPZ não pôde ser aplicado.',
  )
}

export function createFirewallRule(
  rule: FirewallRulePayload,
): Promise<void> {
  return postJSON(
    '/api/firewall/rules',
    rule,
    'Não foi possível criar a regra.',
  )
}

export function applyFirewallRules(): Promise<void> {
  return postJSON(
    '/api/firewall/apply',
    undefined,
    'A regra foi salva, mas não pôde ser aplicada.',
  )
}

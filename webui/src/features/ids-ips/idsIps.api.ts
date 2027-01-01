import { apiFetch, responseErrorMessage } from '@/shared/api/http'
import { controlManagedService } from '@/shared/api/managedServices'
import type {
  IdsAlert,
  IdsAlertPage,
  IdsAlertQuery,
  IdsConfig,
  IdsOverview,
  IdsRulesUpdateResult,
} from './types'

function objectRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object'
    ? value as Record<string, unknown>
    : {}
}

function stringValue(value: unknown): string {
  return typeof value === 'string' ? value : ''
}

function integerValue(value: unknown, fallback = 0): number {
  const number = typeof value === 'number' ? value : Number(value)
  return Number.isFinite(number) ? Math.max(0, Math.trunc(number)) : fallback
}

function optionalPort(value: unknown): number | undefined {
  const number = integerValue(value)
  return number > 0 && number <= 65_535 ? number : undefined
}

function normalizeIdsAlert(value: unknown): IdsAlert | null {
  if (!value || typeof value !== 'object') return null
  const alert = objectRecord(value)
  return {
    timestamp: stringValue(alert.timestamp),
    signature_id: integerValue(alert.signature_id),
    signature: stringValue(alert.signature) || 'Assinatura não informada',
    category: stringValue(alert.category),
    severity: integerValue(alert.severity, 3),
    action: alert.action === 'blocked' ? 'blocked' : 'allowed',
    source_ip: stringValue(alert.source_ip),
    source_port: optionalPort(alert.source_port),
    dest_ip: stringValue(alert.dest_ip),
    dest_port: optionalPort(alert.dest_port),
    protocol: stringValue(alert.protocol),
    app_protocol: stringValue(alert.app_protocol) || undefined,
    interface: stringValue(alert.interface) || undefined,
  }
}

// Normalize at the API boundary as well as keeping the Go response stable.
// This lets a newly built UI recover safely while an older daemon is still
// running during an upgrade and returning `alerts: null`.
export function normalizeIdsAlertPage(value: unknown): IdsAlertPage {
  const page = objectRecord(value)
  const alerts = Array.isArray(page.alerts)
    ? page.alerts.map(normalizeIdsAlert).filter((alert): alert is IdsAlert => alert !== null)
    : []
  const limit = Math.max(1, integerValue(page.limit, 10))
  return {
    since: stringValue(page.since),
    until: stringValue(page.until),
    total: integerValue(page.total),
    period_total: integerValue(page.period_total),
    period_blocked: integerValue(page.period_blocked),
    period_alerted: integerValue(page.period_alerted),
    limit,
    offset: integerValue(page.offset),
    alerts,
    files_read: integerValue(page.files_read),
  }
}

async function expectOK(response: Response, fallback: string): Promise<Response> {
  if (!response.ok) {
    throw new Error(await responseErrorMessage(response, fallback))
  }
  return response
}

function appendAlertRange(params: URLSearchParams, query: IdsAlertQuery) {
  if (query.timeRange !== 'custom') {
    params.set('minutes', query.timeRange)
    return
  }
  const from = new Date(query.customFrom)
  const to = new Date(query.customTo)
  if (Number.isNaN(from.getTime()) || Number.isNaN(to.getTime()) || from >= to) {
    throw new Error('Informe um período válido para consultar os alertas.')
  }
  params.set('from', from.toISOString())
  params.set('to', to.toISOString())
}

export async function fetchIdsAlerts(query: IdsAlertQuery): Promise<IdsAlertPage> {
  const params = new URLSearchParams()
  appendAlertRange(params, query)
  params.set('page', String(query.page))
  params.set('limit', String(query.limit))
  if (query.severity && query.severity !== 'all') params.set('severity', query.severity)
  if (query.action && query.action !== 'all') params.set('action', query.action)
  if (query.search?.trim()) params.set('search', query.search.trim())
  const response = await expectOK(
    await apiFetch(`/api/ids/alerts?${params.toString()}`),
    'Não foi possível consultar o histórico EVE do Suricata.',
  )
  return normalizeIdsAlertPage(await response.json())
}

export async function fetchIdsOverview(): Promise<IdsOverview> {
  const response = await expectOK(
    await apiFetch('/api/ids/overview'),
    'Não foi possível ler o estado do Suricata.',
  )
  return (await response.json()) as IdsOverview
}

export async function saveIdsConfig(config: IdsConfig): Promise<void> {
  await expectOK(
    await apiFetch('/api/ids/config', {
      method: 'PUT',
      body: JSON.stringify(config),
    }),
    'Não foi possível validar e aplicar a configuração do Suricata.',
  )
}

export async function startIdsService(): Promise<void> {
  await controlManagedService('suricata', 'start')
}

export async function stopIdsService(): Promise<void> {
  await controlManagedService('suricata', 'stop')
}

export async function toggleIdsSource(id: string, enabled: boolean): Promise<void> {
  await expectOK(
    await apiFetch('/api/ids/sources', {
      method: 'PUT',
      body: JSON.stringify({ id, enabled }),
    }),
    'Não foi possível alterar a fonte de regras.',
  )
}

export async function updateIdsSources(): Promise<IdsRulesUpdateResult> {
  const response = await expectOK(
    await apiFetch('/api/ids/sources/update', { method: 'POST' }),
    'Não foi possível atualizar as regras do Suricata.',
  )
  return (await response.json()) as IdsRulesUpdateResult
}

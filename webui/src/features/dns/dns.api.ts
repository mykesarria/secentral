import { apiFetch, responseErrorMessage } from '@/shared/api/http'
import { controlManagedService } from '@/shared/api/managedServices'

import {
  normalizeDnsBlocklists,
  normalizeDnsCache,
  normalizeDnsEvents,
  normalizeDnsGlobalConfig,
  normalizeDnsOverrides,
  normalizeDnsStats,
  normalizeDnsStatus,
  normalizeDnsUpstream,
} from './dns.utils'
import type {
  DnsBlocklist,
  DnsBlocklistPayload,
  DnsBlocklistUpdateSummary,
  DnsCacheEntry,
  DnsEventSnapshot,
  DnsGlobalConfig,
  DnsOverride,
  DnsOverrideType,
  DnsStats,
  DnsUpstreamConfig,
} from './types'

interface ErrorPayload {
  error?: string
  fields?: Record<string, string>
}

const emptyBlocklistUpdateSummary = (): DnsBlocklistUpdateSummary => ({
  warnings: [],
  cachedResults: {},
})

async function blocklistUpdateSummary(
  response: Response,
): Promise<DnsBlocklistUpdateSummary> {
  try {
    const payload = (await response.json()) as {
      summary?: {
        warnings?: unknown
        cached_results?: unknown
      }
    }
    const summary = payload.summary
    if (!summary || typeof summary !== 'object') {
      return emptyBlocklistUpdateSummary()
    }

    const warnings = Array.isArray(summary.warnings)
      ? summary.warnings.filter(
          (warning): warning is string => typeof warning === 'string',
        )
      : []
    const cachedResults =
      summary.cached_results &&
      typeof summary.cached_results === 'object' &&
      !Array.isArray(summary.cached_results)
        ? Object.fromEntries(
            Object.entries(summary.cached_results).filter(
              (entry): entry is [string, number] =>
                typeof entry[1] === 'number' &&
                Number.isFinite(entry[1]),
            ),
          )
        : {}

    return { warnings, cachedResults }
  } catch {
    return emptyBlocklistUpdateSummary()
  }
}

async function dnsErrorMessage(
  response: Response,
  fallback: string,
): Promise<string> {
  try {
    const payload = (await response.clone().json()) as ErrorPayload
    const fields = payload.fields
      ? Object.entries(payload.fields)
          .map(([field, message]) => `${field}: ${message}`)
          .join('; ')
      : ''
    if (fields) return fields
    if (payload.error) return payload.error
  } catch {
    // Fall back to the shared response reader for text and invalid JSON.
  }
  return responseErrorMessage(response, fallback)
}

async function requireOK(
  response: Response,
  fallback: string,
): Promise<Response> {
  if (!response.ok) {
    throw new Error(await dnsErrorMessage(response, fallback))
  }
  return response
}

export async function fetchDnsStatus(): Promise<string> {
  const response = await requireOK(
    await apiFetch('/api/dns/status'),
    'Não foi possível consultar o status do Unbound.',
  )
  return normalizeDnsStatus(await response.json())
}

export async function fetchDnsStats(): Promise<DnsStats> {
  const response = await requireOK(
    await apiFetch('/api/dns/stats'),
    'Não foi possível carregar as métricas DNS.',
  )
  return normalizeDnsStats(await response.json())
}

export async function fetchDnsCache(): Promise<DnsCacheEntry[]> {
  const response = await requireOK(
    await apiFetch('/api/dns/cache'),
    'Não foi possível carregar o cache DNS.',
  )
  return normalizeDnsCache(await response.json())
}

export async function fetchDnsEvents(): Promise<DnsEventSnapshot> {
  const response = await requireOK(
    await apiFetch('/api/dns/events?limit=50'),
    'Não foi possível carregar os eventos DNS observados.',
  )
  return normalizeDnsEvents(await response.json())
}

export async function startDnsService(): Promise<void> {
  await controlManagedService('unbound', 'start')
}

export async function stopDnsService(): Promise<void> {
  await controlManagedService('unbound', 'stop')
}

export async function fetchDnsUpstream(): Promise<DnsUpstreamConfig> {
  const response = await requireOK(
    await apiFetch('/api/dns/upstream'),
    'Não foi possível carregar a configuração de upstream.',
  )
  return normalizeDnsUpstream(await response.json())
}

export async function saveDnsUpstream(
  config: DnsUpstreamConfig,
): Promise<void> {
  await requireOK(
    await apiFetch('/api/dns/upstream', {
      method: 'POST',
      body: JSON.stringify({
        dns_upstream_profile: config.profile,
        dns_upstream_custom: config.custom,
      }),
    }),
    'Não foi possível salvar a configuração DNS.',
  )
}

export async function fetchDnsGlobalConfig(): Promise<DnsGlobalConfig> {
  const response = await requireOK(
    await apiFetch('/api/dns/config'),
    'Não foi possível carregar as configurações globais do Unbound.',
  )
  return normalizeDnsGlobalConfig(await response.json())
}

export async function saveDnsGlobalConfig(
  config: DnsGlobalConfig,
): Promise<void> {
  await requireOK(
    await apiFetch('/api/dns/config', {
      method: 'POST',
      body: JSON.stringify(config),
    }),
    'Não foi possível salvar e aplicar as configurações do Unbound.',
  )
}

export async function fetchDnsOverrides(): Promise<DnsOverride[]> {
  const response = await requireOK(
    await apiFetch('/api/dns/overrides'),
    'Não foi possível carregar os overrides DNS.',
  )
  return normalizeDnsOverrides(await response.json())
}

export async function createDnsOverride(
  domain: string,
  type: DnsOverrideType,
): Promise<void> {
  await requireOK(
    await apiFetch('/api/dns/overrides', {
      method: 'POST',
      body: JSON.stringify({ domain, type }),
    }),
    'Não foi possível adicionar o domínio.',
  )
}

export async function deleteDnsOverride(id: string): Promise<void> {
  await requireOK(
    await apiFetch(`/api/dns/overrides/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
    'Não foi possível remover o domínio.',
  )
}

export async function fetchDnsBlocklists(): Promise<DnsBlocklist[]> {
  const response = await requireOK(
    await apiFetch('/api/blocklists?category=dns'),
    'Não foi possível carregar as blocklists DNS.',
  )
  return normalizeDnsBlocklists(await response.json())
}

export async function createDnsBlocklist(
  payload: DnsBlocklistPayload,
): Promise<void> {
  await requireOK(
    await apiFetch('/api/blocklists', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
    'Não foi possível adicionar a blocklist DNS.',
  )
}

export async function toggleDnsBlocklist(
  id: string,
  enabled: boolean,
): Promise<void> {
  await requireOK(
    await apiFetch(`/api/blocklists/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify({ enabled }),
    }),
    'Não foi possível alterar a blocklist DNS.',
  )
}

export async function updateDnsBlocklist(
  id: string,
): Promise<DnsBlocklistUpdateSummary> {
  const response = await requireOK(
    await apiFetch(
      `/api/blocklists/${encodeURIComponent(id)}/update`,
      { method: 'POST' },
    ),
    'Não foi possível atualizar a blocklist DNS.',
  )
  return blocklistUpdateSummary(response)
}

export async function updateAllBlocklists(): Promise<DnsBlocklistUpdateSummary> {
  const response = await requireOK(
    await apiFetch('/api/blocklists/update', { method: 'POST' }),
    'Não foi possível atualizar as blocklists.',
  )
  return blocklistUpdateSummary(response)
}

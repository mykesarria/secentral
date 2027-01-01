import { apiFetch, responseErrorMessage } from '@/shared/api/http'
import type {
  Blocklist,
  BlocklistApplySummary,
  BlocklistCategory,
  CreateBlocklistPayload,
} from './types'

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object'
    ? value as Record<string, unknown>
    : {}
}

function text(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback
}

function finiteNumber(value: unknown): number {
  const parsed = typeof value === 'number' ? value : Number(value)
  return Number.isFinite(parsed) ? parsed : 0
}

function category(value: unknown): BlocklistCategory {
  return value === 'ip' ? 'ip' : 'dns'
}

function normalizeBlocklists(value: unknown): Blocklist[] {
  const payload = record(value)
  const items = Array.isArray(payload.blocklists)
    ? payload.blocklists
    : []

  return items.flatMap((candidate) => {
    const item = record(candidate)
    const id = text(item.id)
    const url = text(item.url)
    if (!id || !url) return []

    return [{
      id,
      name: text(item.name, 'Blocklist'),
      url,
      description: text(item.description),
      category: category(item.category),
      format: text(item.format, 'auto'),
      enabled:
        typeof item.enabled === 'boolean' ? item.enabled : true,
      lastFetched: text(item.last_fetched),
      entryCount: finiteNumber(item.entry_count),
    }]
  })
}

async function requireOK(
  response: Response,
  fallback: string,
): Promise<Response> {
  if (!response.ok) {
    throw new Error(await responseErrorMessage(response, fallback))
  }
  return response
}

export async function fetchBlocklists(): Promise<Blocklist[]> {
  const response = await requireOK(
    await apiFetch('/api/blocklists?category=ip'),
    'Não foi possível carregar as blocklists de IP.',
  )
  return normalizeBlocklists(await response.json())
}

export async function createBlocklist(
  payload: CreateBlocklistPayload,
): Promise<void> {
  await requireOK(
    await apiFetch('/api/blocklists', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
    'Não foi possível adicionar a blocklist de IP.',
  )
}

export async function setBlocklistEnabled(
  id: string,
  enabled: boolean,
): Promise<void> {
  await requireOK(
    await apiFetch(`/api/blocklists/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify({ enabled }),
    }),
    'Não foi possível alterar a blocklist de IP.',
  )
}

export async function updateBlocklist(
  id: string,
): Promise<BlocklistApplySummary> {
  const response = await requireOK(
    await apiFetch(
      `/api/blocklists/${encodeURIComponent(id)}/update`,
      { method: 'POST' },
    ),
    'Não foi possível atualizar a blocklist de IP.',
  )
  return normalizeApplySummary(await response.json())
}

export async function updateAllBlocklists(): Promise<BlocklistApplySummary> {
  const response = await requireOK(
    await apiFetch('/api/blocklists/update', { method: 'POST' }),
    'Não foi possível atualizar as blocklists de IP.',
  )
  return normalizeApplySummary(await response.json())
}

function normalizeApplySummary(value: unknown): BlocklistApplySummary {
  const summary = record(record(value).summary)
  const warnings = Array.isArray(summary.warnings)
    ? summary.warnings.filter((item): item is string => typeof item === 'string')
    : []
  return {
    ipCIDRs: finiteNumber(summary.ip_cidrs),
    ipv4CIDRs: finiteNumber(summary.ip_cidrs_ipv4),
    ipv6CIDRs: finiteNumber(summary.ip_cidrs_ipv6),
    skippedProtected: finiteNumber(summary.ip_cidrs_skipped_protected),
    warnings,
  }
}

export async function removeBlocklist(id: string): Promise<void> {
  await requireOK(
    await apiFetch(`/api/blocklists/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
    'Não foi possível remover a blocklist.',
  )
}

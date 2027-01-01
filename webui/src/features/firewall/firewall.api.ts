import { apiFetch, responseErrorMessage } from '@/shared/api/http'

import { normalizeFirewallRule } from './firewall.utils'
import type {
  FirewallRule,
  FirewallRulePayload,
  FirewallWriteResult,
} from './types'

interface ValidationErrorPayload {
  error?: string
  fields?: Record<string, string>
}

async function firewallErrorMessage(
  response: Response,
  fallback: string,
): Promise<string> {
  try {
    const payload = (await response.clone().json()) as ValidationErrorPayload
    const fields = payload.fields
      ? Object.entries(payload.fields)
          .map(([field, message]) => `${field}: ${message}`)
          .join('; ')
      : ''
    if (fields) return fields
    if (payload.error) return payload.error
  } catch {
    // Fall through to the shared text/JSON response reader.
  }
  return responseErrorMessage(response, fallback)
}

async function writeRule(
  path: string,
  method: 'POST' | 'PUT',
  payload: FirewallRulePayload,
): Promise<FirewallWriteResult> {
  const response = await apiFetch(path, {
    method,
    body: JSON.stringify(payload),
  })
  if (!response.ok) {
    throw new Error(
      await firewallErrorMessage(response, 'Não foi possível salvar a regra.'),
    )
  }
  return (await response.json()) as FirewallWriteResult
}

export async function fetchFirewallRules(): Promise<FirewallRule[]> {
  const response = await apiFetch('/api/firewall/rules')
  if (!response.ok) {
    throw new Error(
      await responseErrorMessage(
        response,
        'Não foi possível carregar as regras do firewall.',
      ),
    )
  }

  const payload = (await response.json()) as { rules?: unknown }
  return Array.isArray(payload.rules)
    ? payload.rules.map(normalizeFirewallRule)
    : []
}

export function createFirewallRule(
  payload: FirewallRulePayload,
): Promise<FirewallWriteResult> {
  return writeRule('/api/firewall/rules', 'POST', payload)
}

export function updateFirewallRule(
  id: string,
  payload: FirewallRulePayload,
): Promise<FirewallWriteResult> {
  return writeRule(`/api/firewall/rules/${encodeURIComponent(id)}`, 'PUT', payload)
}

export async function setFirewallRuleEnabled(
  id: string,
  enabled: boolean,
): Promise<FirewallWriteResult> {
  const response = await apiFetch(
    `/api/firewall/rules/${encodeURIComponent(id)}`,
    { method: 'PATCH', body: JSON.stringify({ enabled }) },
  )
  if (!response.ok) {
    throw new Error(
      await firewallErrorMessage(
        response,
        'Não foi possível alterar o estado da regra.',
      ),
    )
  }
  return (await response.json()) as FirewallWriteResult
}

export async function deleteFirewallRule(id: string): Promise<FirewallWriteResult> {
  const response = await apiFetch(
    `/api/firewall/rules/${encodeURIComponent(id)}`,
    { method: 'DELETE' },
  )
  if (!response.ok) {
    throw new Error(
      await firewallErrorMessage(
        response,
        'Não foi possível remover a regra.',
      ),
    )
  }
  return (await response.json()) as FirewallWriteResult
}

export async function confirmFirewallChange(id: string): Promise<void> {
  const response = await apiFetch(`/api/firewall/pending/${encodeURIComponent(id)}/confirm`, { method: 'POST' })
  if (!response.ok) {
    throw new Error(await firewallErrorMessage(response, 'A alteração não pôde ser confirmada.'))
  }
}

export async function cancelFirewallChange(id: string): Promise<void> {
  const response = await apiFetch(`/api/firewall/pending/${encodeURIComponent(id)}`, { method: 'DELETE' })
  if (!response.ok && response.status !== 410) {
    throw new Error(await firewallErrorMessage(response, 'A alteração não pôde ser revertida.'))
  }
}

export async function applyFirewallRules(): Promise<void> {
  const response = await apiFetch('/api/firewall/apply', { method: 'POST' })
  if (!response.ok) {
    throw new Error(
      await firewallErrorMessage(
        response,
        'Não foi possível aplicar as regras no nftables.',
      ),
    )
  }
}

export async function fetchFirewallStatus(): Promise<import('./types').FirewallRuntimeStatus> {
  const response = await apiFetch('/api/firewall/status')
  if (!response.ok) {
    throw new Error(
      await firewallErrorMessage(
        response,
        'Não foi possível carregar o estado do nftables.',
      ),
    )
  }
  const payload = (await response.json()) as Partial<import('./types').FirewallRuntimeStatus>
  const state = payload.status === 'active' || payload.status === 'inactive' || payload.status === 'safe_mode'
    ? payload.status
    : 'unknown'
  return {
    status: state,
    version: typeof payload.version === 'string' ? payload.version : '',
    table: typeof payload.table === 'string' && payload.table ? payload.table : 'inet secentral',
    backend: typeof payload.backend === 'string' && payload.backend ? payload.backend : 'Netlink',
    mode: payload.mode === 'host' || payload.mode === 'gateway' ? payload.mode : '',
    configured_rules: Number.isFinite(Number(payload.configured_rules)) ? Number(payload.configured_rules) : 0,
    enabled_rules: Number.isFinite(Number(payload.enabled_rules)) ? Number(payload.enabled_rules) : 0,
    disabled_rules: Number.isFinite(Number(payload.disabled_rules)) ? Number(payload.disabled_rules) : 0,
    applied_policies: Number.isFinite(Number(payload.applied_policies)) ? Number(payload.applied_policies) : 0,
    desired_signature: typeof payload.desired_signature === 'string' ? payload.desired_signature : '',
    applied_signature: typeof payload.applied_signature === 'string' ? payload.applied_signature : '',
    synchronized: payload.synchronized === true,
    last_applied_at: typeof payload.last_applied_at === 'string' ? payload.last_applied_at : '',
    warning: typeof payload.warning === 'string' ? payload.warning : undefined,
  }
}

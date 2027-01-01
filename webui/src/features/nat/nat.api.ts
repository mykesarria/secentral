import { apiFetch, responseErrorMessage } from '@/shared/api/http'

import { normalizeNatRule } from './nat.utils'
import type { NatRule, NatRulePayload, NatRulesResult, NatRuntimeStatus } from './types'

interface ValidationErrorPayload {
  error?: string
  fields?: Record<string, string>
}

async function natErrorMessage(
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
    // Use the shared response reader for non-JSON error responses.
  }
  return responseErrorMessage(response, fallback)
}

export async function fetchNatRules(): Promise<NatRulesResult> {
  const response = await apiFetch('/api/nat/rules')
  if (!response.ok) {
    throw new Error(
      await natErrorMessage(
        response,
        'Não foi possível carregar as regras de NAT.',
      ),
    )
  }

  const payload = (await response.json()) as { rules?: unknown; runtime?: Partial<NatRuntimeStatus> }
  const runtime = payload.runtime ?? {}
  return {
    rules: Array.isArray(payload.rules) ? payload.rules.map(normalizeNatRule) : [],
    runtime: {
      mode: runtime.mode === 'host' || runtime.mode === 'gateway' ? runtime.mode : '',
      ipv4_only: runtime.ipv4_only !== false,
      enabled_rules: Number.isFinite(Number(runtime.enabled_rules)) ? Number(runtime.enabled_rules) : 0,
      applied_rules: Number.isFinite(Number(runtime.applied_rules)) ? Number(runtime.applied_rules) : 0,
      desired_signature: typeof runtime.desired_signature === 'string' ? runtime.desired_signature : '',
      applied_signature: typeof runtime.applied_signature === 'string' ? runtime.applied_signature : '',
      synchronized: runtime.synchronized === true,
      last_applied_at: typeof runtime.last_applied_at === 'string' ? runtime.last_applied_at : '',
      warning: typeof runtime.warning === 'string' ? runtime.warning : undefined,
    },
  }
}

export async function createNatRule(
  payload: NatRulePayload,
): Promise<NatRule | undefined> {
  const response = await apiFetch('/api/nat/rules', {
    method: 'POST',
    body: JSON.stringify(payload),
  })
  if (!response.ok) {
    throw new Error(
      await natErrorMessage(
        response,
        'Não foi possível criar o Port Forward.',
      ),
    )
  }

  const result = (await response.json()) as { rule?: unknown }
  return result.rule ? normalizeNatRule(result.rule) : undefined
}

export async function toggleNatRule(
  id: string,
  enabled: boolean,
): Promise<void> {
  const response = await apiFetch(
    `/api/nat/rules/${encodeURIComponent(id)}`,
    {
      method: 'PUT',
      body: JSON.stringify({ enabled }),
    },
  )
  if (!response.ok) {
    throw new Error(
      await natErrorMessage(response, 'Não foi possível atualizar a regra NAT.'),
    )
  }
}

export async function deleteNatRule(id: string): Promise<void> {
  const response = await apiFetch(
    `/api/nat/rules/${encodeURIComponent(id)}`,
    { method: 'DELETE' },
  )
  if (!response.ok) {
    throw new Error(
      await natErrorMessage(response, 'Não foi possível remover a regra NAT.'),
    )
  }
}

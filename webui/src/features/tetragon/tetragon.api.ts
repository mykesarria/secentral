import { apiFetch, responseErrorMessage } from '@/shared/api/http'
import type {
  TetragonCategory,
  TetragonCompatibilityCheck,
  TetragonEvent,
  TetragonEventPage,
  TetragonOverview,
  TetragonPolicyStatus,
  TetragonPolicyUpdateResult,
  TetragonProbeCommand,
  TetragonProbeResult,
  TetragonRuntime,
} from './types'

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' ? value as Record<string, unknown> : {}
}

function text(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback
}

function integer(value: unknown, fallback = 0): number {
  const number = typeof value === 'number' ? value : Number(value)
  return Number.isFinite(number) ? Math.max(0, Math.trunc(number)) : fallback
}

function validCategory(value: unknown): Exclude<TetragonCategory, 'all'> {
  switch (value) {
    case 'process': case 'file': case 'privilege': case 'ebpf': case 'network': case 'other': return value
    default: return 'other'
  }
}

function normalizeRuntime(value: unknown): TetragonRuntime {
  const runtime = record(value)
  return {
    installed: Boolean(runtime.installed), version: text(runtime.version) || undefined,
    service_status: text(runtime.service_status, 'unknown'), service_enabled: Boolean(runtime.service_enabled),
    socket_available: Boolean(runtime.socket_available), event_log_ready: Boolean(runtime.event_log_ready),
    event_log_bytes: integer(runtime.event_log_bytes), operating_mode: runtime.operating_mode === 'gateway' ? 'gateway' : 'host',
    observed_at: text(runtime.observed_at),
  }
}

function normalizeCheck(value: unknown): TetragonCompatibilityCheck | null {
  const check = record(value)
  const status = text(check.status)
  if (!['pass', 'warning', 'fail', 'unknown'].includes(status)) return null
  return {
    id: text(check.id) || 'unknown', label: text(check.label) || 'Verificação',
    status: status as TetragonCompatibilityCheck['status'], detail: text(check.detail),
  }
}

function normalizeEvent(value: unknown): TetragonEvent | null {
  const event = record(value)
  const eventType = text(event.event_type)
  if (!eventType) return null
  const pid = integer(event.pid)
  const uid = integer(event.uid)
  return {
    timestamp: text(event.timestamp), category: validCategory(event.category), event_type: eventType,
    process: text(event.process) || undefined, pid: pid || undefined, uid: uid || undefined,
    detail: text(event.detail) || undefined,
  }
}

function normalizeProbeCommand(value: unknown): TetragonProbeCommand {
  const command = record(value)
  return {
    available: Boolean(command.available), success: Boolean(command.success),
    output: Array.isArray(command.output) ? command.output.filter((line): line is string => typeof line === 'string') : [],
  }
}

function normalizePolicy(value: unknown): TetragonPolicyStatus | null {
  const policy = record(value)
  const id = text(policy.id)
  if (!id) return null
  return {
    id,
    title: text(policy.title) || id,
    mode: 'observability',
    enabled: Boolean(policy.enabled),
    managed: Boolean(policy.managed),
    drifted: Boolean(policy.drifted),
    restart_required: Boolean(policy.restart_required),
    detail: text(policy.detail),
  }
}

async function expectOK(response: Response, fallback: string): Promise<Response> {
  if (!response.ok) throw new Error(await responseErrorMessage(response, fallback))
  return response
}

export async function fetchTetragonOverview(): Promise<TetragonOverview> {
  const response = await expectOK(await apiFetch('/api/tetragon/overview'), 'Não foi possível ler o estado do Tetragon.')
  const payload = record(await response.json())
  return {
    runtime: normalizeRuntime(payload.runtime),
    compatibility: Array.isArray(payload.compatibility) ? payload.compatibility.map(normalizeCheck).filter((check): check is TetragonCompatibilityCheck => check !== null) : [],
    policies: Array.isArray(payload.policies) ? payload.policies.map(normalizePolicy).filter((policy): policy is TetragonPolicyStatus => policy !== null) : [],
    tetra_available: Boolean(payload.tetra_available),
    warnings: Array.isArray(payload.warnings) ? payload.warnings.filter((warning): warning is string => typeof warning === 'string') : [],
  }
}

export async function updateTetragonPolicy(id: string, enabled: boolean): Promise<TetragonPolicyUpdateResult> {
  const response = await expectOK(
    await apiFetch(`/api/tetragon/policies/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify({ enabled }),
    }),
    'Não foi possível alterar a política de observabilidade do Tetragon.',
  )
  const payload = record(await response.json())
  const policy = normalizePolicy(payload.policy)
  if (!policy) throw new Error('O Net-Daemon retornou um estado de política inválido.')
  return { policy, restarted: Boolean(payload.restarted), observed_at: text(payload.observed_at) }
}

export async function fetchTetragonEvents(minutes = 60, limit = 200): Promise<TetragonEventPage> {
  const params = new URLSearchParams({ minutes: String(minutes), limit: String(limit) })
  const response = await expectOK(await apiFetch(`/api/tetragon/events?${params.toString()}`), 'Não foi possível ler os eventos do Tetragon.')
  const payload = record(await response.json())
  return {
    generated_at: text(payload.generated_at), since_minutes: integer(payload.since_minutes, minutes),
    limit: integer(payload.limit, limit), log_available: Boolean(payload.log_available),
    log_bytes: integer(payload.log_bytes), warning: text(payload.warning) || undefined,
    events: Array.isArray(payload.events) ? payload.events.map(normalizeEvent).filter((event): event is TetragonEvent => event !== null) : [],
  }
}

export async function runTetragonProbe(runtime: boolean): Promise<TetragonProbeResult> {
  const response = await expectOK(await apiFetch('/api/tetragon/probe', { method: 'POST', body: JSON.stringify({ runtime }) }), 'Não foi possível executar o diagnóstico Tetragon.')
  const payload = record(await response.json())
  const runtimeResult = payload.runtime && typeof payload.runtime === 'object' ? normalizeProbeCommand(payload.runtime) : undefined
  return { config: normalizeProbeCommand(payload.config), runtime: runtimeResult, observed_at: text(payload.observed_at) }
}

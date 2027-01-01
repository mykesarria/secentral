import { apiFetch, responseErrorMessage } from '@/shared/api/http'
import type { LynisFinding, LynisOverview, LynisReportEntry, LynisRun, LynisRuntimeStatus, LynisScanSummary } from './lynis.types'

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' ? value as Record<string, unknown> : {}
}

function text(value: unknown): string { return typeof value === 'string' ? value : '' }
function integer(value: unknown, fallback = 0): number {
  const number = typeof value === 'number' ? value : Number(value)
  return Number.isFinite(number) ? Math.trunc(number) : fallback
}

function runtime(value: unknown): LynisRuntimeStatus {
  const data = record(value)
  return {
    installed: Boolean(data.installed),
    ready: Boolean(data.ready),
    version: text(data.version) || undefined,
    timer_status: text(data.timer_status) || 'not-found',
    timer_enabled: Boolean(data.timer_enabled),
    timer_masked: Boolean(data.timer_masked),
    service_status: text(data.service_status) || 'not-found',
    service_active: Boolean(data.service_active),
    schedule_safe: Boolean(data.schedule_safe),
    scan_running: Boolean(data.scan_running),
    issue_code: text(data.issue_code) || undefined,
    issue_message: text(data.issue_message) || undefined,
    operating_mode: data.operating_mode === 'gateway' ? 'gateway' : 'host',
    observed_at: text(data.observed_at),
  }
}

function summary(value: unknown): LynisScanSummary | undefined {
  const data = record(value)
  const id = integer(data.id)
  if (id < 1) return undefined
  return {
    id,
    status: text(data.status) || 'unknown',
    started_at: text(data.started_at),
    completed_at: text(data.completed_at),
    duration_ms: Math.max(0, integer(data.duration_ms)),
    version: text(data.version) || undefined,
    operating_mode: data.operating_mode === 'gateway' ? 'gateway' : 'host',
    hardening_index: integer(data.hardening_index, -1),
    tests_performed: Math.max(0, integer(data.tests_performed)),
    warning_count: Math.max(0, integer(data.warning_count)),
    suggestion_count: Math.max(0, integer(data.suggestion_count)),
    report_bytes: Math.max(0, integer(data.report_bytes)),
    notice: text(data.notice) || undefined,
    error_code: text(data.error_code) || undefined,
    error_message: text(data.error_message) || undefined,
  }
}

function finding(value: unknown): LynisFinding | null {
  const data = record(value)
  const kind = data.kind === 'warning' ? 'warning' : data.kind === 'suggestion' ? 'suggestion' : null
  const message = text(data.message)
  if (!kind || !message) return null
  return {
    kind,
    test_id: text(data.test_id) || undefined,
    message,
    context: text(data.context) || undefined,
    solution: text(data.solution) || undefined,
  }
}

function reportEntry(value: unknown): LynisReportEntry | null {
  const data = record(value)
  const key = text(data.key)
  if (!key) return null
  return { key, value: text(data.value) }
}

function run(value: unknown): LynisRun | null {
  const data = record(value)
  const parsedSummary = summary(data.summary)
  if (!parsedSummary) return null
  return {
    summary: parsedSummary,
    findings: Array.isArray(data.findings)
      ? data.findings.map(finding).filter((item): item is LynisFinding => item !== null)
      : [],
    report: Array.isArray(data.report)
      ? data.report.map(reportEntry).filter((item): item is LynisReportEntry => item !== null)
      : [],
  }
}

async function expectOK(response: Response, fallback: string): Promise<Response> {
  if (!response.ok) throw new Error(await responseErrorMessage(response, fallback))
  return response
}

export async function fetchLynisOverview(): Promise<LynisOverview> {
  const response = await expectOK(await apiFetch('/api/security/lynis/overview'), 'Não foi possível ler o estado do Lynis.')
  const payload = record(await response.json())
  return {
    runtime: runtime(payload.runtime),
    scan_state: text(payload.scan_state) || 'idle',
    active: summary(payload.active),
    latest: summary(payload.latest),
  }
}

export async function fetchLynisHistory(limit = 20): Promise<LynisScanSummary[]> {
  const response = await expectOK(
    await apiFetch(`/api/security/lynis/history?limit=${encodeURIComponent(String(limit))}`),
    'Não foi possível ler o histórico do Lynis.',
  )
  const payload = await response.json()
  return Array.isArray(payload) ? payload.map(summary).filter((item): item is LynisScanSummary => Boolean(item)) : []
}

export async function fetchLynisRun(runID: number): Promise<LynisRun> {
  const response = await expectOK(
    await apiFetch(`/api/security/lynis/runs/${encodeURIComponent(String(runID))}`),
    'Não foi possível ler a auditoria Lynis.',
  )
  const parsed = run(await response.json())
  if (!parsed) throw new Error('A resposta da auditoria Lynis é inválida.')
  return parsed
}

export async function runLynisAudit(): Promise<LynisRun> {
  const response = await expectOK(
    await apiFetch('/api/security/lynis/audit', { method: 'POST' }),
    'Não foi possível executar a auditoria Lynis.',
  )
  const parsed = run(await response.json())
  if (!parsed) throw new Error('A auditoria Lynis foi aceita sem um estado válido.')
  return parsed
}

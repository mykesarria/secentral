import { apiFetch, responseErrorMessage } from '@/shared/api/http'
import type {
  ChkrootkitFinding,
  ChkrootkitFindingKind,
  ChkrootkitOverview,
  ChkrootkitRun,
  ChkrootkitRuntimeStatus,
  ChkrootkitScanState,
  ChkrootkitScanSummary,
} from './chkrootkit.types'

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' ? value as Record<string, unknown> : {}
}
function text(value: unknown): string { return typeof value === 'string' ? value : '' }
function integer(value: unknown, fallback = 0): number {
  const number = typeof value === 'number' ? value : Number(value)
  return Number.isFinite(number) ? Math.trunc(number) : fallback
}

const findingKinds = new Set<ChkrootkitFindingKind>([
  'infected_indicator', 'vulnerable_disabled', 'packet_sniffer', 'warning',
  'suspicious', 'not_tested', 'not_found',
])
const scanStates = new Set<ChkrootkitScanState>(['idle', 'running', 'completed', 'failed'])

function runtime(value: unknown): ChkrootkitRuntimeStatus {
  const data = record(value)
  return {
    installed: Boolean(data.installed),
    ready: Boolean(data.ready),
    version: text(data.version) || undefined,
    timer_status: text(data.timer_status) || 'not-found',
    timer_enabled: Boolean(data.timer_enabled),
    timer_masked: Boolean(data.timer_masked),
    service_status: text(data.service_status) || 'not-found',
    service_masked: Boolean(data.service_masked),
    service_active: Boolean(data.service_active),
    daily_status: text(data.daily_status) || 'unknown',
    daily_enabled: Boolean(data.daily_enabled),
    schedule_safe: Boolean(data.schedule_safe),
    scan_running: Boolean(data.scan_running),
    issue_code: text(data.issue_code) || undefined,
    issue_message: text(data.issue_message) || undefined,
    operating_mode: data.operating_mode === 'gateway' ? 'gateway' : 'host',
    observed_at: text(data.observed_at),
  }
}

function summary(value: unknown): ChkrootkitScanSummary | undefined {
  const data = record(value)
  const id = integer(data.id)
  if (id < 1) return undefined
  return {
    id,
    status: text(data.status) || 'failed',
    started_at: text(data.started_at),
    completed_at: text(data.completed_at),
    duration_ms: Math.max(0, integer(data.duration_ms)),
    version: text(data.version) || undefined,
    operating_mode: data.operating_mode === 'gateway' ? 'gateway' : 'host',
    tests_checked: Math.max(0, integer(data.tests_checked)),
    clean_count: Math.max(0, integer(data.clean_count)),
    signal_count: Math.max(0, integer(data.signal_count)),
    incomplete_count: Math.max(0, integer(data.incomplete_count)),
    output_bytes: Math.max(0, integer(data.output_bytes)),
    notice: text(data.notice) || undefined,
    error_code: text(data.error_code) || undefined,
    error_message: text(data.error_message) || undefined,
  }
}

function finding(value: unknown): ChkrootkitFinding | null {
  const data = record(value)
  const kind = text(data.kind) as ChkrootkitFindingKind
  const message = text(data.message)
  if (!findingKinds.has(kind) || !message) return null
  return { kind, test: text(data.test) || undefined, message }
}

function run(value: unknown): ChkrootkitRun | null {
  const data = record(value)
  const parsedSummary = summary(data.summary)
  if (!parsedSummary) return null
  return {
    summary: parsedSummary,
    findings: Array.isArray(data.findings)
      ? data.findings.map(finding).filter((item): item is ChkrootkitFinding => item !== null)
      : [],
  }
}

async function expectOK(response: Response, fallback: string): Promise<Response> {
  if (!response.ok) throw new Error(await responseErrorMessage(response, fallback))
  return response
}

export async function fetchChkrootkitOverview(): Promise<ChkrootkitOverview> {
  const response = await expectOK(await apiFetch('/api/security/chkrootkit/overview'), 'Não foi possível ler o estado do chkrootkit.')
  const payload = record(await response.json())
  const stateRaw = text(payload.scan_state) as ChkrootkitScanState
  return {
    runtime: runtime(payload.runtime),
    scan_state: scanStates.has(stateRaw) ? stateRaw : 'idle',
    active: summary(payload.active),
    latest: summary(payload.latest),
  }
}

export async function fetchChkrootkitHistory(limit = 30): Promise<ChkrootkitScanSummary[]> {
  const response = await expectOK(
    await apiFetch(`/api/security/chkrootkit/history?limit=${encodeURIComponent(String(limit))}`),
    'Não foi possível ler o histórico do chkrootkit.',
  )
  const payload = await response.json()
  return Array.isArray(payload) ? payload.map(summary).filter((item): item is ChkrootkitScanSummary => Boolean(item)) : []
}

export async function fetchChkrootkitRun(runID: number): Promise<ChkrootkitRun> {
  const response = await expectOK(
    await apiFetch(`/api/security/chkrootkit/runs/${encodeURIComponent(String(runID))}`),
    'Não foi possível ler a varredura do chkrootkit.',
  )
  const parsed = run(await response.json())
  if (!parsed) throw new Error('A resposta da varredura chkrootkit é inválida.')
  return parsed
}

// The backend returns 202 with a durable running attempt. Completion/failure is
// observed by polling the run resource, so closing the page does not cancel the
// privileged scan.
export async function startChkrootkitScan(): Promise<ChkrootkitRun> {
  const response = await expectOK(
    await apiFetch('/api/security/chkrootkit/scan', { method: 'POST' }),
    'Não foi possível iniciar a varredura chkrootkit.',
  )
  const parsed = run(await response.json())
  if (!parsed) throw new Error('O SECENTRAL iniciou a varredura sem retornar um estado válido.')
  return parsed
}

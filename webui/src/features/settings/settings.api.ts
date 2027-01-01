import { apiFetch, responseErrorMessage } from '@/shared/api/http'
import { controlManagedService, type ManagedServiceAction } from '@/shared/api/managedServices'

async function requireOK(
  response: Response,
  fallback: string,
): Promise<Response> {
  if (!response.ok) {
    throw new Error(await responseErrorMessage(response, fallback))
  }
  return response
}

// ── General settings ────────────────────────────────────────────

export interface GeneralSettingsData {
  mode: 'host' | 'gateway'
  hostname: string
  domain: string
  language: string
  timezone: string
  retentionDays: number
  hostInterface?: string
  wanInterface?: string
  lanInterface?: string
  runtimeHostInterface?: string
  runtimeWanInterface?: string
  runtimeLanInterface?: string
  interfaceAssignmentSource?: 'profile' | 'detected' | ''
  networkReady?: boolean
  networkSynchronized?: boolean
  networkWarning?: string
  restartRequired?: boolean
  applied?: string[]
}

export async function fetchGeneralSettings(): Promise<GeneralSettingsData> {
  const response = await requireOK(
    await apiFetch('/api/settings/general'),
    'Não foi possível carregar as configurações gerais.',
  )
  return await response.json() as GeneralSettingsData
}

export async function saveGeneralSettings(data: GeneralSettingsData): Promise<GeneralSettingsData> {
  const response = await requireOK(
    await apiFetch('/api/settings/general', {
      method: 'PUT',
      body: JSON.stringify(data),
    }),
    'Não foi possível salvar as configurações gerais.',
  )
  return await response.json() as GeneralSettingsData
}

// ── System Info & Components ─────────────────────────────────────

export interface SystemInfoData {
  hostname: string
  osName: string
  kernelVersion: string
  arch: string
  uptime: string
  cpuModel: string
  goVersion: string
  version: string
  buildTime?: string
  commit?: string
}

export async function fetchSystemInfo(): Promise<SystemInfoData> {
  const response = await requireOK(
    await apiFetch('/api/settings/system'),
    'Não foi possível carregar informações do sistema.',
  )
  return await response.json() as SystemInfoData
}

export interface ComponentInfo {
  name: string
  version: string
  status: 'ok' | 'missing' | 'error'
  path: string
}

export async function fetchComponents(): Promise<ComponentInfo[]> {
  const response = await requireOK(
    await apiFetch('/api/settings/components'),
    'Não foi possível carregar componentes do sistema.',
  )
  const data = await response.json() as { components: ComponentInfo[] }
  return data.components || []
}

export interface KernelParamInfo {
  key: string
  value: string
  expected: string
  ok: boolean
  description: string
}

export async function fetchKernelParams(): Promise<KernelParamInfo[]> {
  const response = await requireOK(
    await apiFetch('/api/settings/kernel'),
    'Não foi possível carregar parâmetros do kernel.',
  )
  const data = await response.json() as { params: KernelParamInfo[] }
  return data.params || []
}

// ── Services ────────────────────────────────────────────────────

export interface SystemServiceInfo {
  id: string
  name: string
  description: string
  unit: string
  status: 'active' | 'inactive' | 'failed' | 'activating' | 'deactivating' | 'reloading' | 'maintenance' | 'unknown'
  pid: number
  cpu: string
  memory: string
  uptime: string
  canRestart: boolean
  canStop: boolean
}

export interface ServicesData {
  services: SystemServiceInfo[]
  warning?: string
}

export async function fetchServices(): Promise<ServicesData> {
  const response = await requireOK(
    await apiFetch('/api/system/services'),
    'Não foi possível carregar o status dos serviços.',
  )
  const data = await response.json() as ServicesData
  return { services: data.services || [], warning: data.warning }
}

export async function restartService(id: string): Promise<{ deferred?: boolean }> {
  return await controlManagedService(id, 'restart')
}

export async function setServiceState(
  id: string,
  action: Exclude<ManagedServiceAction, 'restart'>,
): Promise<void> {
  await controlManagedService(id, action)
}

// ── Users Management ────────────────────────────────────────────

export interface SettingsUserData {
  id: string
  username: string
  role: 'admin' | 'operator' | 'readonly'
  email: string
  status: 'active' | 'suspended' | 'locked'
  lastAccess: string
  lastIP: string
  createdAt: string
}

export async function fetchUsers(): Promise<SettingsUserData[]> {
  const response = await requireOK(
    await apiFetch('/api/settings/users'),
    'Não foi possível listar os usuários.',
  )
  const data = await response.json() as { users: SettingsUserData[] }
  return data.users || []
}

export interface CreateUserData {
  username: string
  password: string
  role: string
  email?: string
}

export async function createUser(data: CreateUserData): Promise<void> {
  await requireOK(
    await apiFetch('/api/settings/users', {
      method: 'POST',
      body: JSON.stringify(data),
    }),
    'Não foi possível criar o usuário.',
  )
}

export async function updateUser(id: string, data: { username: string; role: string; email: string }): Promise<{ reauthenticate?: boolean }> {
  const response = await requireOK(
    await apiFetch(`/api/settings/users/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(data),
    }),
    'Não foi possível atualizar o usuário.',
  )
  return await response.json() as { reauthenticate?: boolean }
}

export async function toggleUserStatus(id: string, status: string): Promise<void> {
  await requireOK(
    await apiFetch(`/api/settings/users/${encodeURIComponent(id)}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),
    'Não foi possível alterar o status do usuário.',
  )
}

export async function deleteUser(id: string): Promise<void> {
  await requireOK(
    await apiFetch(`/api/settings/users/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
    'Não foi possível remover o usuário.',
  )
}

export async function resetUserPassword(id: string, newPassword: string): Promise<void> {
  await requireOK(
    await apiFetch(`/api/settings/users/${encodeURIComponent(id)}/password`, {
      method: 'POST',
      body: JSON.stringify({ newPassword }),
    }),
    'Não foi possível redefinir a senha do usuário.',
  )
}

export interface ActiveSessionInfo {
  userId: string
  username: string
  role: 'admin' | 'operator' | 'readonly'
  ip: string
  browser: string
  expiresIn: string
  idleTimeout: string
  idleTimeoutSeconds: number
  loginTime: string
  mustChangePassword: boolean
}

export async function fetchCurrentSession(): Promise<ActiveSessionInfo> {
  const response = await requireOK(
    await apiFetch('/api/settings/session'),
    'Não foi possível obter dados da sessão.',
  )
  return await response.json() as ActiveSessionInfo
}

export async function changeCurrentPassword(currentPassword: string, newPassword: string): Promise<void> {
  await requireOK(
    await apiFetch('/api/settings/session/password', {
      method: 'POST',
      body: JSON.stringify({ currentPassword, newPassword }),
    }),
    'Não foi possível alterar a senha.',
  )
}

export async function logoutCurrentSession(): Promise<void> {
  await requireOK(
    await apiFetch('/api/auth/logout', { method: 'POST' }),
    'Não foi possível encerrar a sessão.',
  )
}

// ── Diagnostics & Network ────────────────────────────────────────

export interface DiagnosticResult {
  tool: string
  target: string
  output: string[]
  status: 'success' | 'error'
  duration: string
}

export async function runDiagnostic(tool: 'ping' | 'dns' | 'traceroute', target: string): Promise<DiagnosticResult> {
  const response = await requireOK(
    await apiFetch(`/api/settings/diagnostic/${tool}`, {
      method: 'POST',
      body: JSON.stringify({ target }),
    }),
    'Falha ao executar ferramenta de diagnóstico.',
  )
  return await response.json() as DiagnosticResult
}

export interface ConnectivityCheckResult {
  label: string
  target: string
  status: 'ok' | 'fail'
  latency?: string
}

export async function runConnectivityTest(): Promise<ConnectivityCheckResult[]> {
  const response = await requireOK(
    await apiFetch('/api/settings/connectivity', {
      method: 'POST',
    }),
    'Falha ao executar teste de conectividade.',
  )
  const data = await response.json() as { checks: ConnectivityCheckResult[] }
  return data.checks || []
}

// ── Maintenance ──────────────────────────────────────────────────

export async function runMaintenanceAction(action: string): Promise<{ result: string; deferred?: boolean }> {
  const response = await requireOK(
    await apiFetch(`/api/settings/maintenance/${action}`, {
      method: 'POST',
    }),
    'Falha ao executar tarefa de manutenção.',
  )
  return await response.json() as { result: string; deferred?: boolean }
}

export interface BackupStatusData {
  lastBackup: string | null
  lastRestore: string | null
  backupSize: string | null
}

export async function fetchBackupStatus(): Promise<BackupStatusData> {
  const response = await requireOK(
    await apiFetch('/api/settings/backup'),
    'Não foi possível carregar o estado dos backups.',
  )
  return await response.json() as BackupStatusData
}

export async function exportConfigurationBackup(passphrase: string): Promise<{ blob: Blob; filename: string }> {
  const response = await requireOK(
    await apiFetch('/api/settings/backup/export', {
      method: 'POST',
      body: JSON.stringify({ passphrase }),
    }),
    'Não foi possível exportar a configuração.',
  )
  const disposition = response.headers.get('Content-Disposition') || ''
  const match = /filename="?([^";]+)"?/i.exec(disposition)
  return {
    blob: await response.blob(),
    filename: match?.[1] || 'secentral-config.scbackup',
  }
}

export async function importConfigurationBackup(file: File, passphrase: string): Promise<{ result: string; deferred?: boolean }> {
  const form = new FormData()
  form.append('file', file, file.name)
  form.append('passphrase', passphrase)
  const response = await requireOK(
    await apiFetch('/api/settings/backup/import', {
      method: 'POST',
      body: form,
    }),
    'Não foi possível restaurar o backup.',
  )
  return await response.json() as { result: string; deferred?: boolean }
}

// ── System Updates ──────────────────────────────────────────────

export interface SystemUpdatesResponse {
  total: number
  security: number
  kernel: string
  packages: Array<{ name: string; version: string; arch: string }>
  checked_at: string
  refreshed?: boolean
  stale?: boolean
  warning?: string
}

export async function fetchSystemUpdates(force = false): Promise<SystemUpdatesResponse> {
  const url = force ? '/api/system/updates/check' : '/api/system/updates'
  const response = await requireOK(
    await apiFetch(url, force ? { method: 'POST' } : undefined),
    'Não foi possível verificar atualizações.',
  )
  return await response.json() as SystemUpdatesResponse
}

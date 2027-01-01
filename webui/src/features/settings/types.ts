export type SystemMode = 'host' | 'gateway'
export type SettingsTab = 'general' | 'services' | 'security' | 'maintenance' | 'network' | 'system'

// ── General ────────────────────────────────────────────────────

export interface SystemInformation {
  hostname: string
  osName: string
  kernelVersion: string
  arch: string
  uptime: string
  cpuModel: string
  goVersion: string
  version: string
  buildTime: string
  commit: string
}

export interface GeneralConfig {
  mode: SystemMode
  hostname: string
  domain: string
  language: string
  timezone: string
  retentionDays: number
}

// ── Services ───────────────────────────────────────────────────

export type ServiceStatus = 'active' | 'inactive' | 'failed' | 'activating' | 'deactivating' | 'reloading' | 'maintenance' | 'unknown'

export interface ServiceInfo {
  id: string
  name: string
  description: string
  unit: string
  status: ServiceStatus
  pid: number
  cpu: string
  memory: string
  uptime: string
  canRestart: boolean
  canStop: boolean
  icon: string
}

// ── Security / Users ───────────────────────────────────────────

export type UserRole = 'admin' | 'operator' | 'readonly'

export interface UserAccount {
  id: string
  username: string
  role: UserRole
  email: string
  lastAccess: string
  lastIP: string
  status: 'active' | 'suspended' | 'locked'
  createdAt: string
}

export interface UserFormData {
  username: string
  password: string
  confirmPassword: string
  role: UserRole
  email: string
}

export interface RoleInfo {
  role: UserRole
  label: string
  description: string
  permissions: string[]
  color: string
}

export interface SessionInfo {
  userId: string
  username: string
  role: UserRole
  ip: string
  browser: string
  expiresIn: string
  idleTimeout: string
  idleTimeoutSeconds: number
  loginTime: string
  mustChangePassword: boolean
}

// ── Maintenance ────────────────────────────────────────────────

export interface MaintenanceAction {
  id: string
  label: string
  description: string
  detail: string
  icon: string
  danger: boolean
  running: boolean
}

export interface BackupInfo {
  lastBackup: string | null
  lastRestore: string | null
  backupSize: string | null
}

// ── Network Diagnostics ────────────────────────────────────────

export type DiagnosticTool = 'ping' | 'dns' | 'traceroute' | 'connectivity'

export interface DiagnosticResult {
  tool: DiagnosticTool
  target: string
  output: string[]
  status: 'idle' | 'running' | 'success' | 'error'
  startedAt: string | null
  duration: string | null
}

export interface ConnectivityCheck {
  label: string
  target: string
  status: 'pending' | 'ok' | 'fail' | 'running'
  latency: string | null
}

// ── System Info ────────────────────────────────────────────────

export interface ComponentVersion {
  name: string
  version: string
  status: 'ok' | 'missing' | 'error'
  path: string
}

export interface KernelParam {
  key: string
  value: string
  expected: string
  ok: boolean
  description: string
}

import { onBeforeUnmount, onMounted, reactive, ref, computed, watch } from 'vue'

import {
  DASHBOARD_SYSTEM_EVENT,
} from '@/shared/contracts/dashboard'
import type { DashboardSystemSnapshot } from '@/shared/contracts/dashboard'
import { useConfirmDialog } from '@/shared/ui/useConfirmDialog'
import { useTransientToast } from '@/shared/ui/useTransientToast'
import {
  fetchGeneralSettings,
  saveGeneralSettings,
  fetchSystemInfo,
  fetchComponents,
  fetchKernelParams,
  fetchServices,
  restartService as apiRestartService,
  setServiceState as apiSetServiceState,
  fetchUsers,
  createUser as apiCreateUser,
  updateUser as apiUpdateUser,
  toggleUserStatus as apiToggleUserStatus,
  deleteUser as apiDeleteUser,
  resetUserPassword as apiResetUserPassword,
  fetchCurrentSession,
  changeCurrentPassword as apiChangeCurrentPassword,
  logoutCurrentSession as apiLogoutCurrentSession,
  runDiagnostic as apiRunDiagnostic,
  runConnectivityTest as apiRunConnectivityTest,
  runMaintenanceAction as apiRunMaintenanceAction,
  fetchBackupStatus,
  exportConfigurationBackup as apiExportConfigurationBackup,
  importConfigurationBackup as apiImportConfigurationBackup,
} from './settings.api'
import type {
  SettingsTab,
  SystemMode,
  SystemInformation,
  ServiceInfo,
  UserAccount,
  UserRole,
  RoleInfo,
  SessionInfo,
  MaintenanceAction,
  BackupInfo,
  DiagnosticResult,
  DiagnosticTool,
  ConnectivityCheck,
  ComponentVersion,
  KernelParam,
} from './types'

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'Erro desconhecido.'
}

const roleDefinitions: RoleInfo[] = [
  {
    role: 'admin', label: 'Administrador', color: 'var(--red3)',
    description: 'Acesso total ao sistema, incluindo gerenciamento de usuários, backup e operações destrutivas.',
    permissions: ['Todas as permissões', 'Gerenciar usuários', 'Backup e restauração', 'Configurações do sistema'],
  },
  {
    role: 'operator', label: 'Operador', color: 'var(--amber3)',
    description: 'Gerencia regras de firewall, NAT, DNS e serviços. Não pode alterar usuários nem configurações globais.',
    permissions: ['Regras de firewall e NAT', 'Serviços DNS e IDS', 'Blocklists', 'Rotas e DHCP'],
  },
  {
    role: 'readonly', label: 'Somente leitura', color: 'var(--blue4)',
    description: 'Visualiza métricas, conexões e configurações. Não pode alterar nenhum estado do sistema.',
    permissions: ['Dashboard e métricas', 'Conexões e logs', 'Visualizar configurações'],
  },
]

export function useSettings() {
  const activeTab = ref<SettingsTab>('general')
  const loading = ref(false)
  const saving = ref(false)

  const {
    toastVisible,
    toastMessage,
    toastTone,
    showToast,
  } = useTransientToast()

  const {
    confirmOpen,
    confirmTitle,
    confirmMessage,
    confirmLabel,
    cancelLabel,
    confirmTone,
    requestConfirmation,
    acceptConfirmation,
    cancelConfirmation,
  } = useConfirmDialog()

  // ── General ──────────────────────────────────────────────────

  const mode = ref<SystemMode | ''>('')
  const hostname = ref('')
  const domain = ref('')
  const language = ref('')
  const timezone = ref('')
  const retentionDays = ref(0)
  const hostInterface = ref('')
  const wanInterface = ref('')
  const lanInterface = ref('')
  const runtimeHostInterface = ref('')
  const runtimeWanInterface = ref('')
  const runtimeLanInterface = ref('')
  const interfaceAssignmentSource = ref<'profile' | 'detected' | ''>('')
  const networkReady = ref(false)
  const networkSynchronized = ref(false)
  const networkWarning = ref('')
  const generalLoaded = ref(false)
  const systemLoaded = ref(false)
  const servicesLoaded = ref(false)
  const loadWarnings = ref<string[]>([])
  const auditLoading = ref(false)
  const auditSaving = ref(false)

  const systemInformation = reactive<SystemInformation>({
    hostname: '—',
    osName: '—',
    kernelVersion: '—',
    arch: '—',
    uptime: '—',
    cpuModel: '—',
    goVersion: '—',
    version: '—',
    buildTime: '',
    commit: 'unknown',
  })

  // ── Services ──────────────────────────────────────────────────

  const services = ref<ServiceInfo[]>([])
  const servicesBusy = ref<string | null>(null)

  const activeServices = computed(() => services.value.filter(s => s.status === 'active').length)
  const totalServices = computed(() => services.value.length)
  const failedServices = computed(() => services.value.filter(s => s.status === 'failed').length)
  const requiredServiceIDs = ['manager', 'netdaemon', 'nftables'] as const
  const systemHealth = computed<'checking' | 'operational' | 'degraded' | 'critical' | 'unknown'>(() => {
    if (loading.value) return 'checking'
    if (!systemLoaded.value || !servicesLoaded.value) return 'unknown'
    const required = requiredServiceIDs.map(id => services.value.find(service => service.id === id))
    if (required.some(service => !service || service.status === 'failed' || service.status === 'inactive')) return 'critical'
    if (required.some(service => service?.status !== 'active') || failedServices.value > 0) return 'degraded'
    return 'operational'
  })
  const systemHealthLabel = computed(() => ({
    checking: 'Verificando…',
    operational: 'Operacional',
    degraded: 'Atenção',
    critical: 'Crítico',
    unknown: 'Indisponível',
  })[systemHealth.value])
  const systemHealthDetail = computed(() => {
    if (systemHealth.value === 'checking') return 'Consultando o sistema e os serviços essenciais'
    if (systemHealth.value === 'unknown') return loadWarnings.value[0] || 'Não foi possível confirmar a saúde do sistema'
    const problems = services.value.filter(service => service.status === 'failed' || (requiredServiceIDs.includes(service.id as typeof requiredServiceIDs[number]) && service.status !== 'active'))
    if (problems.length) return problems.map(service => `${service.name}: ${service.status}`).join(' · ')
    return `${activeServices.value} de ${totalServices.value} serviços em execução`
  })
  const versionLabel = computed(() => {
    const value = systemInformation.version.trim()
    if (!value || value === '—') return 'versão indisponível'
    return value.startsWith('v') ? value : `v${value}`
  })
  const buildDescriptor = computed(() => {
    const parts = [versionLabel.value]
    if (systemInformation.commit && systemInformation.commit !== 'unknown') parts.push(`commit ${systemInformation.commit}`)
    if (systemInformation.buildTime) parts.push(new Date(systemInformation.buildTime).toLocaleString('pt-BR'))
    return parts.join(' · ')
  })
  const modeLabel = computed(() => mode.value === 'gateway' ? 'Gateway' : mode.value === 'host' ? 'Host' : 'Modo desconhecido')

  // ── Security / Users ──────────────────────────────────────────

  const users = ref<UserAccount[]>([])
  const usersLoading = ref(false)
  const showUserModal = ref(false)
  const editingUser = ref<UserAccount | null>(null)
  const roles = ref<RoleInfo[]>(roleDefinitions)

  const sessionInfo = reactive<SessionInfo>({
    userId: '',
    username: '—',
    role: 'readonly',
    ip: '—',
    browser: '—',
    expiresIn: '—',
    idleTimeout: '15 min sem atividade',
    idleTimeoutSeconds: 900,
    loginTime: '—',
    mustChangePassword: false,
  })
  const showPasswordModal = ref(false)
  const passwordBusy = ref(false)
  const isAdmin = computed(() => sessionInfo.role === 'admin')
  const canOperate = computed(() => sessionInfo.role === 'admin' || sessionInfo.role === 'operator')
  const editingOwnAccount = computed(() => Boolean(editingUser.value && sessionInfo.userId && editingUser.value.id === sessionInfo.userId))

  // ── Maintenance ───────────────────────────────────────────────

  const maintenanceActions = ref<MaintenanceAction[]>([
    {
      id: 'dns-cache', label: 'Limpar cache DNS',
      description: 'Remove entradas em cache do Unbound, forçando novas consultas.',
      detail: 'Ação imediata', icon: 'database', danger: false, running: false,
    },
    {
      id: 'nft-reload', label: 'Reaplicar política de firewall',
      description: 'Reconcilia as regras persistidas pelo mesmo controlador usado na tela Firewall.',
      detail: 'Estado desejado', icon: 'refresh-cw', danger: false, running: false,
    },
    {
      id: 'db-optimize', label: 'Verificar e otimizar banco',
      description: 'Executa quick_check, checkpoint WAL, ANALYZE e VACUUM. A compactação só continua se a verificação de integridade passar.',
      detail: 'SQLite · integridade', icon: 'hard-drive', danger: false, running: false,
    },
    {
      id: 'logs-purge', label: 'Expurgar logs antigos',
      description: 'Remove conexões, eventos de firewall, auditoria e amostras de métricas mais antigas que a retenção configurada.',
      detail: `> ${retentionDays.value} dias`, icon: 'trash-2', danger: true, running: false,
    },
    {
      id: 'conntrack-flush', label: 'Limpar tabela conntrack',
      description: 'Remove todas as conexões rastreadas. Conexões ativas serão reabertas.',
      detail: 'Ação imediata', icon: 'x-circle', danger: true, running: false,
    },
    {
      id: 'restart-all', label: 'Reiniciar todos os serviços',
      description: 'Reinicia Manager, Net-Daemon e serviços dependentes em sequência.',
      detail: 'Interrompe acesso temporariamente', icon: 'rotate-cw', danger: true, running: false,
    },
  ])

  const backupInfo = reactive<BackupInfo>({
    lastBackup: null,
    lastRestore: null,
    backupSize: null,
  })
  const backupBusy = ref(false)
  const showBackupModal = ref(false)
  const backupMode = ref<'export' | 'import'>('export')

  // ── Network Diagnostics ───────────────────────────────────────

  const diagnostics = reactive<Record<DiagnosticTool, DiagnosticResult>>({
    ping: { tool: 'ping', target: '1.1.1.1', output: [], status: 'idle', startedAt: null, duration: null },
    dns: { tool: 'dns', target: 'github.com', output: [], status: 'idle', startedAt: null, duration: null },
    traceroute: { tool: 'traceroute', target: '8.8.8.8', output: [], status: 'idle', startedAt: null, duration: null },
    connectivity: { tool: 'connectivity', target: '', output: [], status: 'idle', startedAt: null, duration: null },
  })

  const connectivityChecks = ref<ConnectivityCheck[]>([
    { label: 'Gateway padrão', target: 'gateway', status: 'pending', latency: null },
    { label: 'Internet (ICMP)', target: '1.1.1.1', status: 'pending', latency: null },
    { label: 'Resolução DNS', target: 'dns.quad9.net', status: 'pending', latency: null },
    { label: 'HTTPS externo', target: 'cloudflare.com', status: 'pending', latency: null },
  ])

  // ── System ────────────────────────────────────────────────────

  const components = ref<ComponentVersion[]>([])
  const kernelParams = ref<KernelParam[]>([])
  const componentIssueCount = computed(() => components.value.filter(component => component.status !== 'ok').length)

  let servicePollTimer: number | undefined

  // ── Actions ───────────────────────────────────────────────────

  function selectTab(tab: SettingsTab) {
    activeTab.value = tab
    if (tab === 'services' || tab === 'system') void refreshServices()
  }

  function receiveSystemSnapshot(event: Event) {
    const snapshot = (event as CustomEvent<DashboardSystemSnapshot>).detail
    if (!snapshot || typeof snapshot !== 'object') return
    if (snapshot.hostname) {
      systemInformation.hostname = snapshot.hostname
      hostname.value = snapshot.hostname
    }
    if (snapshot.osName) systemInformation.osName = snapshot.osName
    if (snapshot.kernelVersion) systemInformation.kernelVersion = snapshot.kernelVersion
  }

  function decorateServices(items: Awaited<ReturnType<typeof fetchServices>>['services']): ServiceInfo[] {
    return items.map(service => ({
      ...service,
      icon: service.id === 'nftables' ? 'shield' : service.id === 'unbound' ? 'database' : service.id === 'suricata' ? 'zap' : service.id === 'manager' ? 'cpu' : service.id === 'netdaemon' ? 'terminal' : 'network',
    }))
  }

  async function refreshServices() {
    try {
      const result = await fetchServices()
      services.value = decorateServices(result.services)
      servicesLoaded.value = !result.warning
      loadWarnings.value = loadWarnings.value.filter(warning => warning !== 'Status dos serviços indisponível.')
      if (result.warning) loadWarnings.value.push('Status dos serviços indisponível.')
    } catch {
      servicesLoaded.value = false
      if (!loadWarnings.value.includes('Status dos serviços indisponível.')) loadWarnings.value.push('Status dos serviços indisponível.')
    }
  }

  async function loadInitialData() {
    loading.value = true
    loadWarnings.value = []
    generalLoaded.value = false
    systemLoaded.value = false
    servicesLoaded.value = false
    try {
      let currentSession: Awaited<ReturnType<typeof fetchCurrentSession>>
      try {
        currentSession = await fetchCurrentSession()
        Object.assign(sessionInfo, currentSession)
      } catch {
        loadWarnings.value.push('Sessão atual indisponível.')
        return
      }

      // AppShell owns the global first-login gate. Keep this local fallback for
      // alternate mounts of SettingsView, but never depend on navigating to Config.
      if (currentSession.mustChangePassword) {
        activeTab.value = 'security'
        showPasswordModal.value = true
        return
      }

      const baseRequests = await Promise.allSettled([
        fetchGeneralSettings(),
        fetchSystemInfo(),
        fetchServices(),
        fetchComponents(),
        fetchKernelParams(),
      ])
      const [general, sysInfo, svcs, comps, kparams] = baseRequests

      if (general.status === 'fulfilled') {
        mode.value = general.value.mode
        hostname.value = general.value.hostname
        domain.value = general.value.domain
        language.value = general.value.language
        timezone.value = general.value.timezone
        retentionDays.value = general.value.retentionDays
        hostInterface.value = general.value.hostInterface || ''
        wanInterface.value = general.value.wanInterface || ''
        lanInterface.value = general.value.lanInterface || ''
        runtimeHostInterface.value = general.value.runtimeHostInterface || ''
        runtimeWanInterface.value = general.value.runtimeWanInterface || ''
        runtimeLanInterface.value = general.value.runtimeLanInterface || ''
        interfaceAssignmentSource.value = general.value.interfaceAssignmentSource || ''
        networkReady.value = Boolean(general.value.networkReady)
        networkSynchronized.value = Boolean(general.value.networkSynchronized)
        networkWarning.value = general.value.networkWarning || ''
        generalLoaded.value = true
      } else {
        loadWarnings.value.push('Configurações gerais indisponíveis.')
      }

      if (sysInfo.status === 'fulfilled') {
        Object.assign(systemInformation, sysInfo.value)
        if (sysInfo.value.hostname) hostname.value = sysInfo.value.hostname
        systemLoaded.value = true
      } else {
        loadWarnings.value.push('Informações do sistema indisponíveis.')
      }

      if (svcs.status === 'fulfilled') {
        services.value = decorateServices(svcs.value.services)
        servicesLoaded.value = !svcs.value.warning
        if (svcs.value.warning) loadWarnings.value.push('Status dos serviços indisponível.')
      } else {
        loadWarnings.value.push('Status dos serviços indisponível.')
      }

      if (comps.status === 'fulfilled') components.value = comps.value
      if (kparams.status === 'fulfilled') kernelParams.value = kparams.value

      // Users and encrypted-backup metadata are administrator-only endpoints.
      // Operators/read-only users should not generate avoidable 403s simply by
      // opening Config.
      if (currentSession.role === 'admin') {
        const [usrs, backup] = await Promise.allSettled([fetchUsers(), fetchBackupStatus()])
        if (usrs.status === 'fulfilled') {
          users.value = usrs.value.map(u => ({
            id: u.id,
            username: u.username,
            role: u.role,
            email: u.email,
            status: u.status,
            lastAccess: u.lastAccess,
            lastIP: u.lastIP,
            createdAt: u.createdAt,
          }))
        }
        if (backup.status === 'fulfilled') Object.assign(backupInfo, backup.value)
      }
    } finally {
      loading.value = false
    }
  }

  async function saveGeneralConfig() {
    if (saving.value) return
    if (!generalLoaded.value || !mode.value) {
      showToast('As configurações gerais ainda não foram carregadas.', 'warn')
      return
    }
    saving.value = true
    try {
      const saved = await saveGeneralSettings({
        mode: mode.value as SystemMode,
        hostname: hostname.value,
        domain: domain.value,
        language: language.value,
        timezone: timezone.value,
        retentionDays: retentionDays.value,
      })
      mode.value = saved.mode
      hostname.value = saved.hostname
      domain.value = saved.domain
      language.value = saved.language
      timezone.value = saved.timezone
      retentionDays.value = saved.retentionDays
      hostInterface.value = saved.hostInterface || ''
      wanInterface.value = saved.wanInterface || ''
      lanInterface.value = saved.lanInterface || ''
      runtimeHostInterface.value = saved.runtimeHostInterface || runtimeHostInterface.value
      runtimeWanInterface.value = saved.runtimeWanInterface || runtimeWanInterface.value
      runtimeLanInterface.value = saved.runtimeLanInterface || runtimeLanInterface.value
      interfaceAssignmentSource.value = saved.interfaceAssignmentSource || ''
      networkReady.value = Boolean(saved.networkReady)
      networkSynchronized.value = Boolean(saved.networkSynchronized)
      networkWarning.value = saved.networkWarning || ''
      systemInformation.hostname = saved.hostname
      const modeBadge = document.getElementById('mode-badge')
      if (modeBadge) {
        modeBadge.textContent = mode.value === 'gateway' ? 'Gateway' : 'Host'
      }
      const restartMessage = saved.restartRequired ? ' O Net-Daemon será reiniciado para aplicar o novo modo.' : ''
      showToast(`Configurações gerais salvas com sucesso.${restartMessage}`, 'ok')
    } catch (error) {
      showToast(errorMessage(error), 'warn')
    } finally {
      saving.value = false
    }
  }

  async function saveAuditConfig() {
    if (!generalLoaded.value || !mode.value) {
      showToast('As configurações gerais ainda não foram carregadas.', 'warn')
      return
    }
    const days = Number(retentionDays.value)
    if (!Number.isFinite(days) || days < 1) {
      showToast('A retenção deve ser de pelo menos 1 dia.', 'warn')
      return
    }
    auditSaving.value = true
    try {
      await saveGeneralSettings({
        mode: mode.value as SystemMode,
        hostname: hostname.value,
        domain: domain.value,
        language: language.value,
        timezone: timezone.value,
        retentionDays: days,
      })
      showToast('Configuração de auditoria salva com sucesso.', 'ok')
    } catch (error) {
      showToast(errorMessage(error), 'warn')
    } finally {
      auditSaving.value = false
    }
  }

  function openNetworkCenter() {
    const networkNav = document.querySelector<HTMLElement>('.nav-item-slim[data-page="network"]')
    if (networkNav) {
      networkNav.click()
      return
    }
    showToast('Abra a tela Rede para alterar as funções Host/WAN/LAN das interfaces.', 'warn')
  }

  // ── Service Actions ───────────────────────────────────────────

  async function restartService(serviceId: string) {
    servicesBusy.value = serviceId
    const svc = services.value.find(s => s.id === serviceId)
    if (svc) showToast(`Reiniciando ${svc.name}…`, 'ok')

    try {
      const result = await apiRestartService(serviceId)
      if (result.deferred) {
        showToast(`${svc?.name || 'Serviço'} será reiniciado com segurança. A interface pode oscilar por alguns instantes.`, 'ok')
        window.setTimeout(() => {
          void refreshServices()
        }, 4000)
      } else {
        await refreshServices()
        showToast(`${svc?.name || 'Serviço'} reiniciado com sucesso.`, 'ok')
      }
    } catch (error) {
      showToast(errorMessage(error), 'warn')
    } finally {
      servicesBusy.value = null
    }
  }

  async function toggleService(serviceId: string) {
    servicesBusy.value = serviceId
    const svc = services.value.find(s => s.id === serviceId)
    if (svc) showToast(`Alterando estado de ${svc.name}…`, 'ok')

    try {
      const action = svc?.status === 'active' ? 'stop' : 'start'
      await apiSetServiceState(serviceId, action)
      await refreshServices()
      showToast(`Estado de ${svc?.name || 'serviço'} alterado.`, 'ok')
    } catch (error) {
      showToast(errorMessage(error), 'warn')
    } finally {
      servicesBusy.value = null
    }
  }

  // ── Maintenance Actions ───────────────────────────────────────

  async function runMaintenanceAction(actionId: string) {
    const action = maintenanceActions.value.find(a => a.id === actionId)
    if (!action || action.running) return
    if (action.danger) {
      const accepted = await requestConfirmation({
        title: `${action.label}?`,
        message: action.id === 'conntrack-flush'
          ? 'Todas as conexões rastreadas serão removidas e sessões ativas poderão ser interrompidas.'
          : action.id === 'restart-all'
            ? 'Os serviços serão reiniciados em ordem segura e a interface ficará temporariamente indisponível.'
            : 'Esta ação remove dados antigos conforme a política de retenção e não pode ser desfeita.',
        confirmLabel: 'Executar ação',
        tone: 'danger',
      })
      if (!accepted) return
    }
    action.running = true
    showToast(`Executando: ${action.label}…`, 'ok')

    try {
      const res = await apiRunMaintenanceAction(actionId)
      const suffix = res.deferred ? ' A interface pode ficar indisponível por alguns instantes.' : ''
      showToast(`${action.label}: ${res.result}.${suffix}`, 'ok')
    } catch (error) {
      showToast(errorMessage(error), 'warn')
    } finally {
      action.running = false
    }
  }

  function openBackupModal(modeValue: 'export' | 'import') {
    backupMode.value = modeValue
    showBackupModal.value = true
  }

  function closeBackupModal() {
    if (!backupBusy.value) showBackupModal.value = false
  }

  async function refreshBackupInfo() {
    try {
      Object.assign(backupInfo, await fetchBackupStatus())
    } catch {
      // Backup metadata is informative and must not block the rest of Config.
    }
  }

  async function exportConfigurationBackup(passphrase: string) {
    backupBusy.value = true
    try {
      const { blob, filename } = await apiExportConfigurationBackup(passphrase)
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement('a')
      anchor.href = url
      anchor.download = filename
      document.body.appendChild(anchor)
      anchor.click()
      anchor.remove()
      URL.revokeObjectURL(url)
      showBackupModal.value = false
      await refreshBackupInfo()
      showToast('Backup criptografado exportado com sucesso.', 'ok')
    } catch (error) {
      showToast(errorMessage(error), 'warn')
    } finally {
      backupBusy.value = false
    }
  }

  async function importConfigurationBackup(file: File, passphrase: string) {
    const accepted = await requestConfirmation({
      title: 'Restaurar configuração?',
      message: 'O banco atual será preservado para rollback, mas o Manager reiniciará e a sessão será encerrada.',
      confirmLabel: 'Validar e restaurar',
      tone: 'danger',
    })
    if (!accepted) return
    backupBusy.value = true
    try {
      const result = await apiImportConfigurationBackup(file, passphrase)
      showBackupModal.value = false
      showToast(`${result.result}. Reconectando após a restauração…`, 'ok')
      window.setTimeout(() => window.location.replace('/'), 2500)
    } catch (error) {
      showToast(errorMessage(error), 'warn')
    } finally {
      backupBusy.value = false
    }
  }

  // ── Network Diagnostic Actions ────────────────────────────────

  async function runDiagnostic(tool: DiagnosticTool, target?: string) {
    const diag = diagnostics[tool]
    if (target !== undefined) diag.target = target
    diag.status = 'running'
    diag.output = []
    diag.startedAt = new Date().toLocaleTimeString('pt-BR')

    try {
      const res = await apiRunDiagnostic(tool as 'ping' | 'dns' | 'traceroute', diag.target)
      diag.output = res.output
      diag.duration = res.duration
      diag.status = res.status === 'success' ? 'success' : 'error'
    } catch (error) {
      diag.output = [errorMessage(error)]
      diag.status = 'error'
    }
  }

  async function runConnectivityTest() {
    for (const check of connectivityChecks.value) {
      check.status = 'running'
      check.latency = null
    }

    try {
      const results = await apiRunConnectivityTest()
      for (const res of results) {
        const check = connectivityChecks.value.find(c => c.label === res.label || c.target === res.target)
        if (check) {
          check.status = res.status === 'ok' ? 'ok' : 'fail'
          check.latency = res.latency || null
        }
      }
      showToast('Teste de conectividade concluído.', 'ok')
    } catch (error) {
      for (const check of connectivityChecks.value) {
        check.status = 'fail'
      }
      showToast(errorMessage(error), 'warn')
    }
  }

  // ── User Actions ──────────────────────────────────────────────

  function openUserModal(user?: UserAccount) {
    editingUser.value = user || null
    showUserModal.value = true
  }

  function closeUserModal() {
    showUserModal.value = false
    editingUser.value = null
  }

  async function reloadUsers() {
    usersLoading.value = true
    try {
      const fetched = await fetchUsers()
      users.value = fetched.map(u => ({
        id: u.id,
        username: u.username,
        role: u.role,
        email: u.email,
        status: u.status,
        lastAccess: u.lastAccess,
        lastIP: u.lastIP,
        createdAt: u.createdAt,
      }))
    } catch {
      // Keep existing user list if fail
    } finally {
      usersLoading.value = false
    }
  }

  async function saveUser(data: {
    username: string
    password: string
    role: UserRole
    email: string
  }) {
    saving.value = true
    try {
      if (editingUser.value) {
        if (editingOwnAccount.value && data.password.trim()) {
          showToast('Use “Alterar minha senha” para modificar a senha da conta atualmente autenticada.', 'warn')
          return
        }
        const updateResult = await apiUpdateUser(editingUser.value.id, {
          username: data.username,
          role: data.role,
          email: data.email,
        })
        if (updateResult.reauthenticate) {
          closeUserModal()
          showToast('Sua identidade de acesso mudou. Entre novamente para continuar.', 'ok')
          try { await apiLogoutCurrentSession() } catch { /* auth_version already revoked */ }
          window.setTimeout(() => window.location.replace('/'), 500)
          return
        }
        if (data.password.trim()) {
          await apiResetUserPassword(editingUser.value.id, data.password)
        }
        showToast(`Usuário ${data.username} atualizado${data.password.trim() ? ' e senha redefinida' : ''}.`, 'ok')
      } else {
        await apiCreateUser({
          username: data.username,
          password: data.password,
          role: data.role,
          email: data.email,
        })
        showToast(`Usuário ${data.username} criado com sucesso.`, 'ok')
      }
      closeUserModal()
      await reloadUsers()
    } catch (error) {
      showToast(errorMessage(error), 'warn')
    } finally {
      saving.value = false
    }
  }

  async function removeUser(userId: string) {
    const user = users.value.find(u => u.id === userId)
    if (!user) return
    const accepted = await requestConfirmation({
      title: `Remover ${user.username}?`,
      message: 'A conta será removida permanentemente e todas as sessões associadas serão invalidadas.',
      confirmLabel: 'Remover usuário',
      tone: 'danger',
    })
    if (!accepted) return
    try {
      await apiDeleteUser(userId)
      showToast(`Usuário ${user?.username || userId} removido.`, 'ok')
      await reloadUsers()
    } catch (error) {
      showToast(errorMessage(error), 'warn')
    }
  }

  async function toggleUserStatus(userId: string) {
    const user = users.value.find(u => u.id === userId)
    if (!user) return
    const nextStatus = user.status === 'active' ? 'suspended' : 'active'
    try {
      await apiToggleUserStatus(userId, nextStatus)
      showToast(`${user.username} — status alterado.`, 'ok')
      await reloadUsers()
    } catch (error) {
      showToast(errorMessage(error), 'warn')
    }
  }

  function openPasswordModal() {
    showPasswordModal.value = true
  }

  function closePasswordModal() {
    if (!passwordBusy.value && !sessionInfo.mustChangePassword) showPasswordModal.value = false
  }

  async function changeCurrentPassword(currentPassword: string, newPassword: string) {
    passwordBusy.value = true
    try {
      await apiChangeCurrentPassword(currentPassword, newPassword)
      showPasswordModal.value = false
      showToast('Senha alterada. Entre novamente com a nova senha.', 'ok')
      if (servicePollTimer !== undefined) {
        window.clearInterval(servicePollTimer)
        servicePollTimer = undefined
      }
      await apiLogoutCurrentSession().catch(() => undefined)
      window.setTimeout(() => window.location.replace('/'), 500)
    } catch (error) {
      showToast(errorMessage(error), 'warn')
    } finally {
      passwordBusy.value = false
    }
  }

  async function logoutCurrentSession() {
    if (servicePollTimer !== undefined) {
      window.clearInterval(servicePollTimer)
      servicePollTimer = undefined
    }
    try {
      await apiLogoutCurrentSession()
    } catch {
      // Redirect even if the server was restarted or the cookie is already gone.
    }
    window.location.replace('/')
  }

  // ── Lifecycle ─────────────────────────────────────────────────

  watch(retentionDays, (days: number) => {
    const action = maintenanceActions.value.find(item => item.id === 'logs-purge')
    if (action) action.detail = days > 0 ? `> ${days} dias` : 'Retenção não carregada'
  }, { immediate: true })

  onMounted(() => {
    window.addEventListener(DASHBOARD_SYSTEM_EVENT, receiveSystemSnapshot)
    void loadInitialData()
    servicePollTimer = window.setInterval(() => {
      if (document.visibilityState === 'visible' && !sessionInfo.mustChangePassword) {
        void refreshServices()
      }
    }, 30_000)
  })

  onBeforeUnmount(() => {
    window.removeEventListener(DASHBOARD_SYSTEM_EVENT, receiveSystemSnapshot)
    if (servicePollTimer !== undefined) window.clearInterval(servicePollTimer)
  })

  return {
    // Tab control
    activeTab,
    selectTab,
    loading,
    saving,

    // General
    mode,
    hostname,
    domain,
    language,
    timezone,
    retentionDays,
    hostInterface,
    wanInterface,
    lanInterface,
    runtimeHostInterface,
    runtimeWanInterface,
    runtimeLanInterface,
    interfaceAssignmentSource,
    networkReady,
    networkSynchronized,
    networkWarning,
    auditLoading,
    auditSaving,
    systemInformation,
    generalLoaded,
    systemLoaded,
    servicesLoaded,
    loadWarnings,
    systemHealth,
    systemHealthLabel,
    systemHealthDetail,
    versionLabel,
    buildDescriptor,
    modeLabel,
    saveGeneralConfig,
    openNetworkCenter,
    saveAuditConfig,

    // Services
    services,
    servicesBusy,
    activeServices,
    totalServices,
    failedServices,
    restartService,
    toggleService,

    // Security / Users
    users,
    usersLoading,
    showUserModal,
    editingUser,
    roles,
    sessionInfo,
    isAdmin,
    canOperate,
    editingOwnAccount,
    showPasswordModal,
    passwordBusy,
    openUserModal,
    closeUserModal,
    saveUser,
    removeUser,
    toggleUserStatus,
    openPasswordModal,
    closePasswordModal,
    changeCurrentPassword,
    logoutCurrentSession,

    // Maintenance
    maintenanceActions,
    backupInfo,
    backupBusy,
    showBackupModal,
    backupMode,
    runMaintenanceAction,
    openBackupModal,
    closeBackupModal,
    exportConfigurationBackup,
    importConfigurationBackup,

    // Network Diagnostics
    diagnostics,
    connectivityChecks,
    runDiagnostic,
    runConnectivityTest,

    // System
    components,
    kernelParams,
    componentIssueCount,

    // Confirmation dialog
    confirmOpen,
    confirmTitle,
    confirmMessage,
    confirmLabel,
    cancelLabel,
    confirmTone,
    acceptConfirmation,
    cancelConfirmation,

    // Toast
    toastVisible,
    toastMessage,
    toastTone,
    showToast,
  }
}

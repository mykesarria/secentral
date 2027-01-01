<script setup lang="ts">
import { computed, ref } from 'vue'
import UiConfirmDialog from '@/shared/ui/UiConfirmDialog.vue'
import UiSelect from '@/shared/ui/UiSelect.vue'
import UiSwitch from '@/shared/ui/UiSwitch.vue'
import { useAppTheme, type AppEffects, type AppTheme } from '@/app/theme'
import type { UiSelectOption, UiSelectValue } from '@/shared/ui/select'
import { generateTemporaryPassword } from './password'
import { useSettings } from './useSettings'
import type { SettingsTab, SystemMode, UserAccount, UserRole, DiagnosticTool } from './types'
import './settings.css'

const modeOptions = [
  { value: 'gateway', label: 'Gateway — rotear e proteger rede' },
  { value: 'host', label: 'Host — proteger apenas este servidor' },
] satisfies readonly UiSelectOption[]

const langOptions = [
  { value: 'pt-BR', label: 'Português (Brasil)' },
  { value: 'en-US', label: 'English (US)' },
  { value: 'es', label: 'Español' },
] satisfies readonly UiSelectOption[]

const themeOptions = [
  { value: 'modern-dark', label: 'Moderno escuro — padrão' },
  { value: 'modern-light', label: 'Moderno claro — Fluent' },
  { value: 'classic-dark', label: 'Clássico SECENTRAL — tema original' },
] satisfies readonly UiSelectOption[]

const effectsOptions = [
  { value: 'auto', label: 'Automáticos — seguem o sistema' },
  { value: 'reduced', label: 'Reduzidos — sem transparência ou movimento' },
] satisfies readonly UiSelectOption[]

const tzOptions = [
  { value: 'America/Porto_Velho', label: 'América/Porto Velho (AMT)' },
  { value: 'America/Sao_Paulo', label: 'América/São Paulo (BRT)' },
  { value: 'America/New_York', label: 'América/New York (EST)' },
  { value: 'Europe/London', label: 'Europa/London (GMT)' },
  { value: 'UTC', label: 'UTC' },
] satisfies readonly UiSelectOption[]

const roleOptions = [
  { value: 'admin', label: 'Administrador' },
  { value: 'operator', label: 'Operador' },
  { value: 'readonly', label: 'Somente leitura' },
] satisfies readonly UiSelectOption[]

const tabs: readonly [SettingsTab, string][] = [
  ['general', 'Geral'],
  ['services', 'Serviços'],
  ['security', 'Segurança'],
  ['maintenance', 'Manutenção'],
  ['network', 'Rede'],
  ['system', 'Sistema'],
]

const s = useSettings()
const appTheme = useAppTheme()
const themeLabels: Record<AppTheme, string> = {
  'modern-dark': 'Moderno escuro',
  'modern-light': 'Moderno claro',
  'classic-dark': 'Clássico',
}
const themeLabel = computed(() => themeLabels[appTheme.currentTheme.value])

const rolePillClass: Record<UserRole, string> = {
  admin: 'pill-admin',
  operator: 'pill-warn',
  readonly: 'pill-info',
}

const roleLabel: Record<UserRole, string> = {
  admin: 'Admin',
  operator: 'Operador',
  readonly: 'Leitura',
}

const svcStatusLabel: Record<string, string> = {
  active: 'Ativo',
  inactive: 'Inativo',
  failed: 'Falha',
  activating: 'Iniciando…',
  unknown: 'Desconhecido',
}

function setMode(v: UiSelectValue) { s.mode.value = v as SystemMode }
function setLang(v: UiSelectValue) { s.language.value = String(v) }
function setTz(v: UiSelectValue) { s.timezone.value = String(v) }
function setTheme(v: UiSelectValue) { void appTheme.setTheme(v as AppTheme) }
function setEffects(v: UiSelectValue) { appTheme.setEffects(v as AppEffects) }

// ── New user form state ─────────────────────────────────────
const newUsername = ref('')
const newPassword = ref('')
const newPasswordVisible = ref(false)
const generatedPassword = ref(false)
const newRole = ref<UserRole>('operator')
const newEmail = ref('')

const currentPassword = ref('')
const changedPassword = ref('')
const changedPasswordConfirm = ref('')

const backupPassphrase = ref('')
const backupPassphraseConfirm = ref('')
const backupFile = ref<File | null>(null)

function modalUsername() { return s.editingUser.value ? s.editingUser.value.username : newUsername.value }
function setModalUsername(v: string) { if (s.editingUser.value) s.editingUser.value.username = v; else newUsername.value = v }
function modalEmail() { return s.editingUser.value ? s.editingUser.value.email : newEmail.value }
function setModalEmail(v: string) { if (s.editingUser.value) s.editingUser.value.email = v; else newEmail.value = v }
function modalRole() { return s.editingUser.value?.role || newRole.value }
function setModalRole(v: UiSelectValue) { if (s.editingUser.value) s.editingUser.value.role = v as UserRole; else newRole.value = v as UserRole }

function openUserEditor(user?: UserAccount) {
  newUsername.value = user?.username || ''
  newPassword.value = ''
  newPasswordVisible.value = false
  generatedPassword.value = false
  newRole.value = user?.role || 'operator'
  newEmail.value = user?.email || ''
  s.openUserModal(user ? { ...user } : undefined)
}

function generateUserPassword() {
  try {
    newPassword.value = generateTemporaryPassword()
    newPasswordVisible.value = true
    generatedPassword.value = true
    s.showToast('Senha temporária gerada. Copie-a antes de salvar o usuário.', 'ok')
  } catch (error) {
    s.showToast(error instanceof Error ? error.message : 'Não foi possível gerar a senha temporária.', 'warn')
  }
}

function submitUser() {
  s.saveUser({
    username: modalUsername(),
    password: newPassword.value,
    role: modalRole(),
    email: modalEmail(),
  })
}

function submitPasswordChange() {
  if (changedPassword.value !== changedPasswordConfirm.value) {
    s.showToast('A confirmação da nova senha não confere.', 'warn')
    return
  }
  void s.changeCurrentPassword(currentPassword.value, changedPassword.value)
}

function closePasswordModal() {
  s.closePasswordModal()
  currentPassword.value = ''
  changedPassword.value = ''
  changedPasswordConfirm.value = ''
}

function openBackup(mode: 'export' | 'import') {
  backupPassphrase.value = ''
  backupPassphraseConfirm.value = ''
  backupFile.value = null
  s.openBackupModal(mode)
}

function closeBackup() {
  s.closeBackupModal()
  if (!s.backupBusy.value) {
    backupPassphrase.value = ''
    backupPassphraseConfirm.value = ''
    backupFile.value = null
  }
}

function selectBackupFile(event: Event) {
  backupFile.value = (event.target as HTMLInputElement).files?.[0] || null
}

function submitBackup() {
  if (backupPassphrase.value.length < 12) {
    s.showToast('A frase secreta precisa ter pelo menos 12 caracteres.', 'warn')
    return
  }
  if (backupPassphrase.value !== backupPassphraseConfirm.value) {
    s.showToast('A confirmação da frase secreta não confere.', 'warn')
    return
  }
  if (s.backupMode.value === 'export') {
    void s.exportConfigurationBackup(backupPassphrase.value)
    return
  }
  if (!backupFile.value) {
    s.showToast('Selecione um arquivo .scbackup.', 'warn')
    return
  }
  void s.importConfigurationBackup(backupFile.value, backupPassphrase.value)
}

function confirmRemoveUser(userId: string, _username: string) {
  void s.removeUser(userId)
}
</script>

<template>
  <div id="page-system" class="page cfg-page" data-native-view="system" data-feature-status="completed">
    <div id="page-users" style="display:none"></div>

    <!-- ── Tabs ──────────────────────────────────────────── -->
    <div class="tabs cfg-tabs" role="tablist" aria-label="Seções de Configuração">
      <button
        v-for="item in tabs" :key="item[0]"
        type="button"
        :class="['tab', { active: s.activeTab.value === item[0] }]"
        role="tab"
        :aria-selected="s.activeTab.value === item[0]"
        @click="s.selectTab(item[0])"
      >{{ item[1] }}</button>
    </div>

    <!-- ── Action Bar ────────────────────────────────────── -->
    <div class="cfg-actionbar">
      <div class="cfg-bar-info">
        <span :class="['cfg-dot', s.systemHealth.value]" :title="s.systemHealthLabel.value"></span>
        <div>
          <strong>
            SECENTRAL <span class="cfg-version">{{ s.versionLabel.value }}</span>
            <span :class="['cfg-health-label', s.systemHealth.value]">{{ s.systemHealthLabel.value }}</span>
          </strong>
          <span>{{ s.modeLabel.value }} · {{ s.systemInformation.hostname || 'hostname indisponível' }} · {{ s.systemInformation.osName }} · {{ s.systemHealthDetail.value }}</span>
        </div>
      </div>
      <div class="cfg-bar-actions">
        <span v-if="s.saving.value" class="cfg-spinner"><i aria-hidden="true"></i>Salvando…</span>
      </div>
    </div>

    <div v-if="s.loadWarnings.value.length" class="cfg-load-banner" role="alert">
      <strong>Algumas informações não puderam ser confirmadas.</strong>
      <span>{{ s.loadWarnings.value.join(' ') }}</span>
    </div>

    <!-- ═══════════════════════════════════════════════════ -->
    <!-- ── TAB: Geral ────────────────────────────────────── -->
    <!-- ═══════════════════════════════════════════════════ -->
    <section v-show="s.activeTab.value === 'general'" class="cfg-tab-pane">
      <div class="cfg-grid-2">
        <div class="cfg-card">
          <div class="cfg-card-header"><span class="cfg-card-title">Modo de operação</span><span class="pill pill-info">{{ s.modeLabel.value }}</span></div>
          <div class="cfg-card-body">
            <p class="cfg-desc">Define o comportamento do Net-Daemon: <b>Host</b> protege apenas esta máquina; <b>Gateway</b> roteia e protege toda a rede LAN.</p>
            <div class="cfg-field">
              <label for="sys-mode">Modo</label>
              <UiSelect id="sys-mode" :model-value="s.mode.value" :options="modeOptions" :disabled="!s.generalLoaded.value" aria-label="Modo de operação" @update:model-value="setMode" />
            </div>
            <div :class="['cfg-interface-summary', (!s.networkReady.value || !s.networkSynchronized.value) && 'is-warn']">
              <template v-if="s.mode.value === 'gateway'">
                <span><b>WAN</b><code>{{ s.wanInterface.value || 'não atribuída' }}</code></span>
                <span><b>LAN</b><code>{{ s.lanInterface.value || 'não atribuída' }}</code></span>
              </template>
              <span v-else><b>Host</b><code>{{ s.hostInterface.value || 'não atribuída' }}</code></span>
              <small v-if="s.networkSynchronized.value" class="cfg-sync-ok">aplicada</small>
              <small v-else-if="s.networkReady.value">pendente de reconciliação</small>
              <small v-if="s.interfaceAssignmentSource.value === 'detected'">detectada automaticamente</small>
            </div>
            <p v-if="s.networkWarning.value" class="cfg-inline-warning">{{ s.networkWarning.value }}</p>
            <button type="button" class="btn btn-ghost cfg-network-link" @click="s.openNetworkCenter">Configurar interfaces em Rede</button>
          </div>
        </div>

        <div class="cfg-card">
          <div class="cfg-card-header"><span class="cfg-card-title">Identificação</span></div>
          <div class="cfg-card-body">
            <p class="cfg-desc">O hostname é aplicado ao sistema operacional. O domínio abaixo é metadado administrativo; domínios DHCP/DNS são definidos por rede na tela Rede.</p>
            <div class="cfg-field" style="margin-bottom:10px">
              <label for="sys-hostname">Hostname</label>
              <input id="sys-hostname" v-model="s.hostname.value" type="text" :disabled="!s.generalLoaded.value" />
              <input id="sys-os" type="hidden" :value="s.systemInformation.osName" />
              <input id="sys-kernel" type="hidden" :value="s.systemInformation.kernelVersion" />
            </div>
            <div class="cfg-field">
              <label for="cfg-domain">Domínio local</label>
              <input id="cfg-domain" v-model="s.domain.value" type="text" :disabled="!s.generalLoaded.value" />
            </div>
          </div>
        </div>

        <div class="cfg-card">
          <div class="cfg-card-header"><span class="cfg-card-title">Localização</span></div>
          <div class="cfg-card-body">
            <div class="cfg-field" style="margin-bottom:10px">
              <label>Idioma da interface</label>
              <UiSelect :model-value="s.language.value" :options="langOptions" :disabled="!s.generalLoaded.value" @update:model-value="setLang" />
              <small>A interface desta versão permanece em pt-BR; esta preferência é preservada como metadado para futura tradução completa.</small>
            </div>
            <div class="cfg-field">
              <label>Fuso horário</label>
              <UiSelect :model-value="s.timezone.value" :options="tzOptions" :disabled="!s.generalLoaded.value" @update:model-value="setTz" />
            </div>
          </div>
        </div>

        <div class="cfg-card cfg-appearance-card">
          <div class="cfg-card-header">
            <span class="cfg-card-title">Aparência</span>
            <span class="pill pill-info">{{ themeLabel }}</span>
          </div>
          <div class="cfg-card-body">
            <p class="cfg-desc">A identidade visual é separada da estrutura das telas. A preferência fica salva neste navegador e pode ser alterada sem modificar o backend.</p>
            <div class="cfg-field">
              <label for="cfg-theme">Tema da interface</label>
              <UiSelect id="cfg-theme" :model-value="appTheme.currentTheme.value" :options="themeOptions" :disabled="appTheme.themeLoading.value" aria-label="Tema da interface" @update:model-value="setTheme" />
            </div>
            <div class="cfg-field cfg-appearance-effects">
              <label for="cfg-effects">Efeitos visuais</label>
              <UiSelect id="cfg-effects" :model-value="appTheme.currentEffects.value" :options="effectsOptions" aria-label="Efeitos visuais" @update:model-value="setEffects" />
              <small>O modo reduzido remove Acrylic, luz responsiva e movimento sem alterar o contraste ou o tema escolhido.</small>
            </div>
            <div class="theme-preview" aria-hidden="true">
              <span class="theme-preview-swatch"></span>
              <span class="theme-preview-swatch"></span>
              <span class="theme-preview-swatch"></span>
            </div>
            <p class="theme-preview-note">Os três temas compartilham o mesmo contrato semântico; a preferência fica somente neste navegador.</p>
          </div>
        </div>

        <div class="cfg-card">
          <div class="cfg-card-header"><span class="cfg-card-title">Auditoria e Retenção</span></div>
          <div class="cfg-card-body">
            <p class="cfg-desc">Quantidade de dias que conexões, logs e amostras do Dashboard ficam armazenados antes do expurgo automático.</p>
            <div class="cfg-field cfg-field-inline">
              <label for="sys-retention">Dias de retenção</label>
              <input id="sys-retention" v-model.number="s.retentionDays.value" type="number" min="1" max="3650" :disabled="s.auditLoading.value || s.auditSaving.value || !s.generalLoaded.value" />
            </div>
          </div>
          <div class="cfg-card-footer">
            <button type="button" class="btn btn-primary" :disabled="s.saving.value || !s.isAdmin.value || !s.generalLoaded.value" @click="s.saveGeneralConfig">{{ s.saving.value ? 'Salvando…' : 'Salvar configurações' }}</button>
          </div>
        </div>
      </div>
    </section>

    <!-- ═══════════════════════════════════════════════════ -->
    <!-- ── TAB: Serviços ─────────────────────────────────── -->
    <!-- ═══════════════════════════════════════════════════ -->
    <section v-show="s.activeTab.value === 'services'" class="cfg-tab-pane">
      <div class="cfg-stats">
        <div class="cfg-stat"><span class="cfg-stat-label">Total</span><div class="cfg-stat-val num">{{ s.totalServices.value }}</div><span class="cfg-stat-sub">serviços monitorados</span></div>
        <div class="cfg-stat"><span class="cfg-stat-label">Ativos</span><div class="cfg-stat-val ok num">{{ s.activeServices.value }}</div><span class="cfg-stat-sub">em execução</span></div>
        <div class="cfg-stat"><span class="cfg-stat-label">Falhas</span><div class="cfg-stat-val" :class="s.failedServices.value > 0 ? 'err' : ''">{{ s.failedServices.value }}</div><span class="cfg-stat-sub">requer atenção</span></div>
      </div>

      <div class="cfg-svc-grid">
        <div v-for="svc in s.services.value" :key="svc.id" :class="['cfg-svc-card', svc.status]">
          <div class="cfg-svc-head">
            <div>
              <strong>{{ svc.name }}</strong>
              <code>{{ svc.unit }}</code>
            </div>
            <span :class="['pill', svc.status === 'active' ? 'pill-ok' : svc.status === 'failed' ? 'pill-err' : 'pill-warn']">
              {{ svcStatusLabel[svc.status] || svc.status }}
            </span>
          </div>
          <div class="cfg-svc-desc">{{ svc.description }}</div>
          <div class="cfg-svc-meta">
            <span>PID: <strong>{{ svc.pid || '—' }}</strong></span>
            <span>CPU: <strong>{{ svc.cpu }}</strong></span>
            <span>RAM: <strong>{{ svc.memory }}</strong></span>
            <span>Uptime: <strong>{{ svc.uptime }}</strong></span>
          </div>
          <div v-if="s.isAdmin.value" class="cfg-svc-actions">
            <button v-if="svc.canRestart && svc.status === 'active'" type="button" class="btn btn-ghost" :disabled="s.servicesBusy.value === svc.id" @click="s.restartService(svc.id)">
              {{ s.servicesBusy.value === svc.id ? 'Reiniciando…' : 'Reiniciar' }}
            </button>
            <button v-if="svc.canStop && svc.status === 'active'" type="button" class="btn btn-ghost" :disabled="s.servicesBusy.value === svc.id" @click="s.toggleService(svc.id)">Parar</button>
            <button v-if="(svc.canStop || svc.canRestart) && (svc.status === 'inactive' || svc.status === 'failed')" type="button" class="btn btn-success" :disabled="s.servicesBusy.value === svc.id" @click="s.toggleService(svc.id)">
              {{ s.servicesBusy.value === svc.id ? 'Iniciando…' : 'Iniciar' }}
            </button>
          </div>
        </div>
      </div>
    </section>

    <!-- ═══════════════════════════════════════════════════ -->
    <!-- ── TAB: Segurança ────────────────────────────────── -->
    <!-- ═══════════════════════════════════════════════════ -->
    <section v-show="s.activeTab.value === 'security'" class="cfg-tab-pane">
      <div class="cfg-actionbar" style="min-height:auto;padding:9px 14px">
        <div class="cfg-bar-info">
          <div><strong>Usuários e Acesso</strong><span>{{ s.users.value.length }} conta(s) · 3 perfis disponíveis</span></div>
        </div>
        <div class="cfg-bar-actions">
          <button v-if="s.isAdmin.value" type="button" class="btn btn-primary" @click="openUserEditor()">+ Novo usuário</button>
        </div>
      </div>

      <div v-if="s.isAdmin.value" class="cfg-card cfg-users-card">
        <div class="cfg-users-scroll">
          <table class="tbl cfg-users-table">
            <thead>
              <tr><th></th><th>Usuário</th><th>Perfil</th><th>E-mail</th><th>Último acesso</th><th>IP</th><th>Status</th><th></th></tr>
            </thead>
            <tbody>
              <tr v-for="user in s.users.value" :key="user.id">
                <td><span :class="['cfg-dot', user.status === 'active' ? 'active' : user.status === 'locked' ? 'critical' : 'degraded']" style="width:7px;height:7px;flex:0 0 7px"></span></td>
                <td class="users-name">{{ user.username }}</td>
                <td><span :class="['pill', rolePillClass[user.role]]">{{ roleLabel[user.role] }}</span></td>
                <td><span class="num">{{ user.email || '—' }}</span></td>
                <td><span class="num">{{ user.lastAccess }}</span></td>
                <td><code style="font-size:10px;color:var(--text2)">{{ user.lastIP }}</code></td>
                <td><span :class="['pill', user.status === 'active' ? 'pill-ok' : user.status === 'locked' ? 'pill-err' : 'pill-warn']">{{ user.status === 'active' ? 'Ativo' : user.status === 'locked' ? 'Bloqueado' : 'Suspenso' }}</span></td>
                <td>
                  <button type="button" class="btn btn-ghost" @click="openUserEditor(user)">editar</button>
                  <button type="button" :class="['btn', user.status === 'active' ? 'btn-warning' : 'btn-success']" :disabled="user.username === s.sessionInfo.username" :title="user.username === s.sessionInfo.username ? 'A sessão atual não pode ser suspensa por aqui.' : ''" @click="s.toggleUserStatus(user.id)">{{ user.status === 'active' ? 'suspender' : 'ativar' }}</button>
                  <button type="button" class="btn btn-danger cfg-remove-user-button" :disabled="user.username === s.sessionInfo.username" :title="user.username === s.sessionInfo.username ? 'A sessão atual não pode ser removida.' : ''" @click="confirmRemoveUser(user.id, user.username)">remover</button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div v-else class="cfg-card">
        <div class="cfg-card-body"><p class="cfg-desc">O gerenciamento de contas é restrito a administradores. Sua sessão mantém acesso às informações e ações permitidas pelo perfil atual.</p></div>
      </div>

      <div class="cfg-grid-3">
        <div v-for="role in s.roles.value" :key="role.role" class="cfg-role-card">
          <div class="cfg-role-name" :style="{ color: role.color }">{{ role.label }}</div>
          <div class="cfg-role-desc">{{ role.description }}</div>
          <div class="cfg-role-perms">
            <span v-for="perm in role.permissions" :key="perm">{{ perm }}</span>
          </div>
        </div>
      </div>

      <div class="cfg-card">
        <div class="cfg-card-header"><span class="cfg-card-title">Sessão atual</span></div>
        <div class="cfg-card-body">
          <div class="cfg-session">
            <div><span>Usuário</span><strong>{{ s.sessionInfo.username }}</strong></div>
            <div><span>Perfil</span><strong>{{ roleLabel[s.sessionInfo.role] }}</strong></div>
            <div><span>IP</span><strong>{{ s.sessionInfo.ip }}</strong></div>
            <div><span>Navegador</span><strong>{{ s.sessionInfo.browser }}</strong></div>
            <div><span>Token de acesso</span><strong>{{ s.sessionInfo.expiresIn }}</strong></div>
            <div><span>Expiração por inatividade</span><strong>{{ s.sessionInfo.idleTimeout }}</strong></div>
            <div><span>Login</span><strong>{{ s.sessionInfo.loginTime }}</strong></div>
          </div>
        </div>
        <div class="cfg-card-footer">
          <button type="button" class="btn btn-ghost" @click="s.openPasswordModal">Alterar minha senha</button>
          <button type="button" class="btn btn-danger cfg-logout-button" @click="s.logoutCurrentSession">Encerrar sessão</button>
        </div>
      </div>
    </section>

    <!-- ═══════════════════════════════════════════════════ -->
    <!-- ── TAB: Manutenção ───────────────────────────────── -->
    <!-- ═══════════════════════════════════════════════════ -->
    <section v-show="s.activeTab.value === 'maintenance'" class="cfg-tab-pane">
      <div class="cfg-maint-grid">
        <div v-for="action in s.maintenanceActions.value" :key="action.id" :class="['cfg-maint-card', { danger: action.danger }]">
          <div class="cfg-maint-label">{{ action.label }}</div>
          <div class="cfg-maint-desc">{{ action.description }}</div>
          <div class="cfg-maint-detail">{{ action.detail }}</div>
          <button type="button" :class="['btn', action.danger ? 'btn-danger' : 'btn-ghost']" :disabled="action.running || !s.isAdmin.value" @click="s.runMaintenanceAction(action.id)">
            {{ action.running ? 'Executando…' : 'Executar' }}
          </button>
        </div>
      </div>

      <div class="cfg-card">
        <div class="cfg-card-header"><span class="cfg-card-title">Backup e Restauração</span><span class="pill pill-ok">Criptografado</span></div>
        <div class="cfg-card-body">
          <p class="cfg-desc">Exporta regras, DNS, usuários e perfis de rede em um arquivo autenticado e criptografado. Telemetria, conexões e auditoria não são incluídas.</p>
          <div class="cfg-backup-actions">
            <button type="button" class="btn btn-primary" :disabled="s.backupBusy.value || !s.isAdmin.value" @click="openBackup('export')">Exportar configuração</button>
            <button type="button" class="btn btn-ghost" :disabled="s.backupBusy.value || !s.isAdmin.value" @click="openBackup('import')">Importar backup</button>
          </div>
          <p class="cfg-desc" style="margin-top:10px;margin-bottom:0">
            Último backup: <b>{{ s.backupInfo.lastBackup || 'nunca' }}</b>
            <span v-if="s.backupInfo.backupSize"> · {{ s.backupInfo.backupSize }}</span><br />
            Última restauração: <b>{{ s.backupInfo.lastRestore || 'nunca' }}</b>
          </p>
        </div>
      </div>
    </section>

    <!-- ═══════════════════════════════════════════════════ -->
    <!-- ── TAB: Rede (Diagnósticos) ──────────────────────── -->
    <!-- ═══════════════════════════════════════════════════ -->
    <section v-show="s.activeTab.value === 'network'" class="cfg-tab-pane">
      <div v-for="tool in (['ping', 'dns', 'traceroute'] as DiagnosticTool[])" :key="tool" class="cfg-diag-card">
        <div class="cfg-diag-header">
          <strong>{{ { ping: 'Ping', dns: 'DNS Lookup', traceroute: 'Traceroute' }[tool] }}</strong>
          <input v-model="s.diagnostics[tool].target" type="text" :disabled="!s.canOperate.value" :placeholder="{ ping: 'Host ou IP', dns: 'Domínio', traceroute: 'Host ou IP' }[tool]" @keyup.enter="s.runDiagnostic(tool)" />
          <button type="button" class="btn" :disabled="s.diagnostics[tool].status === 'running' || !s.canOperate.value" @click="s.runDiagnostic(tool)">
            {{ s.diagnostics[tool].status === 'running' ? 'Executando…' : 'Executar' }}
          </button>
        </div>
        <div class="cfg-diag-output">
          <div v-if="!s.diagnostics[tool].output.length" class="empty">Pressione Executar para iniciar o diagnóstico.</div>
          <div v-for="(line, i) in s.diagnostics[tool].output" :key="i" class="line">{{ line }}</div>
        </div>
        <div class="cfg-diag-footer">
          <span v-if="s.diagnostics[tool].startedAt">Iniciado: {{ s.diagnostics[tool].startedAt }}</span>
          <span v-if="s.diagnostics[tool].duration">Duração: {{ s.diagnostics[tool].duration }}</span>
        </div>
      </div>

      <div class="cfg-card">
        <div class="cfg-card-header">
          <span class="cfg-card-title">Teste de conectividade</span>
          <button type="button" class="btn btn-ghost" @click="s.runConnectivityTest">Testar tudo</button>
        </div>
        <div class="cfg-card-body">
          <div class="cfg-conn-grid">
            <div v-for="check in s.connectivityChecks.value" :key="check.target" :class="['cfg-conn-item', check.status]">
              <span class="cfg-conn-label">{{ check.label }}</span>
              <div :class="['cfg-conn-status', check.status]">{{ { pending: '—', running: '…', ok: '✓', fail: '✗' }[check.status] }}</div>
              <span v-if="check.latency" class="cfg-conn-latency">{{ check.latency }}</span>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- ═══════════════════════════════════════════════════ -->
    <!-- ── TAB: Sistema ──────────────────────────────────── -->
    <!-- ═══════════════════════════════════════════════════ -->
    <section v-show="s.activeTab.value === 'system'" class="cfg-tab-pane">
      <div class="cfg-grid-2">
        <div class="cfg-card">
          <div class="cfg-card-header"><span class="cfg-card-title">Componentes instalados</span><span :class="['pill', s.componentIssueCount.value ? 'pill-warn' : 'pill-ok']">{{ s.components.value.length }} detectados<span v-if="s.componentIssueCount.value"> · {{ s.componentIssueCount.value }} alerta(s)</span></span></div>
          <div class="cfg-card-body cfg-info-list">
            <div v-for="comp in s.components.value" :key="comp.name">
              <span :class="['cfg-check', comp.status === 'ok' ? 'ok' : comp.status === 'missing' ? 'warn' : 'err']">{{ comp.status === 'ok' ? '✓' : '!' }}</span>
              <div>
                <strong>{{ comp.name }}</strong>
                <span>{{ comp.version }} · {{ comp.path }}</span>
              </div>
            </div>
          </div>
        </div>

        <div class="cfg-card">
          <div class="cfg-card-header"><span class="cfg-card-title">Parâmetros do Kernel</span></div>
          <div class="cfg-card-body cfg-info-list">
            <div v-for="param in s.kernelParams.value" :key="param.key">
              <span :class="['cfg-check', param.ok ? 'ok' : 'warn']">{{ param.ok ? '✓' : '!' }}</span>
              <div>
                <strong class="cfg-kv"><span>{{ param.key }}</span><code>{{ param.value }}</code></strong>
                <span>{{ param.description }}</span>
              </div>
            </div>
          </div>
        </div>

        <div class="cfg-card">
          <div class="cfg-card-header"><span class="cfg-card-title">Sistema Operacional</span></div>
          <div class="cfg-card-body cfg-info-list">
            <div><span :class="['cfg-check', s.systemLoaded.value ? 'ok' : 'warn']">{{ s.systemLoaded.value ? '✓' : '!' }}</span><div><strong>{{ s.systemInformation.osName }}</strong><span>Kernel {{ s.systemInformation.kernelVersion }}</span></div></div>
            <div><span :class="['cfg-check', s.systemLoaded.value ? 'ok' : 'warn']">{{ s.systemLoaded.value ? '✓' : '!' }}</span><div><strong>Hostname: {{ s.systemInformation.hostname }}</strong><span>Arquitetura: {{ s.systemInformation.arch }} · {{ s.systemInformation.goVersion }}</span></div></div>
          </div>
        </div>

        <div class="cfg-about">
          <div class="cfg-about-logo">SECENTRAL</div>
          <div class="cfg-about-ver">{{ s.buildDescriptor.value }}</div>
          <p class="cfg-about-license">Firewall Linux com interface web · Modos Host e Gateway<br />Inspirado no OPNsense e pfSense · Arquitetura Manager + Net-Daemon</p>
        </div>
      </div>
    </section>

    <!-- ── User Modal ────────────────────────────────────── -->
    <div v-if="s.showUserModal.value" class="cfg-modal-backdrop" @click.self="s.closeUserModal">
      <div class="cfg-modal">
        <div class="cfg-modal-header">
          <h3>{{ s.editingUser.value ? 'Editar usuário' : 'Novo usuário' }}</h3>
          <button type="button" class="btn btn-ghost" @click="s.closeUserModal">✕</button>
        </div>
        <form class="cfg-modal-body" @submit.prevent="submitUser">
          <div class="cfg-field">
            <label>Nome de usuário</label>
            <input :value="modalUsername()" type="text" required @input="setModalUsername(($event.target as HTMLInputElement).value)" />
          </div>
          <div class="cfg-field">
            <label for="cfg-user-password">{{ s.editingUser.value ? 'Redefinir senha (opcional)' : 'Senha temporária' }}</label>
            <input
              id="cfg-user-password"
              v-model="newPassword"
              :type="newPasswordVisible ? 'text' : 'password'"
              :required="!s.editingUser.value"
              :disabled="s.editingOwnAccount.value"
              minlength="12"
              maxlength="72"
              autocomplete="new-password"
              @input="generatedPassword = false"
            />
            <div v-if="!s.editingOwnAccount.value" class="cfg-password-actions">
              <button
                v-if="!s.editingUser.value"
                type="button"
                class="btn btn-ghost"
                @click="generateUserPassword"
              >
                Gerar senha aleatória
              </button>
              <button
                v-if="newPassword"
                type="button"
                class="btn btn-ghost"
                @click="newPasswordVisible = !newPasswordVisible"
              >
                {{ newPasswordVisible ? 'Ocultar senha' : 'Mostrar senha' }}
              </button>
            </div>
            <small v-if="s.editingOwnAccount.value">Para sua própria conta, use “Alterar minha senha” na seção de sessão.</small>
            <small v-else-if="generatedPassword">Senha temporária de 20 caracteres gerada localmente com aleatoriedade criptográfica. Copie-a antes de salvar; ela não será exibida novamente.</small>
            <small v-else>{{ s.editingUser.value ? 'Deixe vazio para manter a senha atual. A senha redefinida é temporária, revoga as sessões e exige troca no próximo acesso.' : 'Informe uma senha ou use o gerador. O usuário será obrigado a substituí-la no primeiro acesso.' }}</small>
          </div>
          <div class="cfg-field">
            <label>Perfil de acesso</label>
            <UiSelect :model-value="modalRole()" :options="roleOptions" @update:model-value="setModalRole" />
          </div>
          <div class="cfg-field">
            <label>E-mail (opcional)</label>
            <input :value="modalEmail()" type="email" @input="setModalEmail(($event.target as HTMLInputElement).value)" />
          </div>
          <div class="cfg-modal-footer" style="padding:0;border:0">
            <button type="button" class="btn btn-ghost" @click="s.closeUserModal">Cancelar</button>
            <button type="submit" class="btn btn-primary" :disabled="s.saving.value">{{ s.saving.value ? 'Salvando…' : 'Salvar' }}</button>
          </div>
        </form>
      </div>
    </div>

    <!-- ── Password Modal ────────────────────────────────── -->
    <div v-if="s.showPasswordModal.value" class="cfg-modal-backdrop" @click.self="closePasswordModal">
      <div class="cfg-modal">
        <div class="cfg-modal-header">
          <h3>Alterar minha senha</h3>
          <button v-if="!s.sessionInfo.mustChangePassword" type="button" class="btn btn-ghost" :disabled="s.passwordBusy.value" @click="closePasswordModal">✕</button>
        </div>
        <form class="cfg-modal-body" @submit.prevent="submitPasswordChange">
          <p v-if="s.sessionInfo.mustChangePassword" class="cfg-desc cfg-password-required">Esta é uma senha inicial. Defina uma nova senha exclusiva antes de acessar as demais funções.</p>
          <div class="cfg-field">
            <label for="current-password">Senha atual</label>
            <input id="current-password" v-model="currentPassword" type="password" required maxlength="72" autocomplete="current-password" />
          </div>
          <div class="cfg-field">
            <label for="changed-password">Nova senha</label>
            <input id="changed-password" v-model="changedPassword" type="password" required minlength="12" maxlength="72" autocomplete="new-password" />
            <small>Entre 12 caracteres e 72 bytes, com maiúscula, minúscula, número e símbolo.</small>
          </div>
          <div class="cfg-field">
            <label for="changed-password-confirm">Confirmar nova senha</label>
            <input id="changed-password-confirm" v-model="changedPasswordConfirm" type="password" required minlength="12" maxlength="72" autocomplete="new-password" />
          </div>
          <div class="cfg-modal-footer" style="padding:0;border:0">
            <button v-if="!s.sessionInfo.mustChangePassword" type="button" class="btn btn-ghost" :disabled="s.passwordBusy.value" @click="closePasswordModal">Cancelar</button>
            <button type="submit" class="btn btn-primary" :disabled="s.passwordBusy.value">{{ s.passwordBusy.value ? 'Alterando…' : 'Alterar senha' }}</button>
          </div>
        </form>
      </div>
    </div>

    <!-- ── Encrypted backup modal ──────────────────────── -->
    <div v-if="s.showBackupModal.value" class="cfg-modal-backdrop" @click.self="closeBackup">
      <div class="cfg-modal">
        <div class="cfg-modal-header">
          <h3>{{ s.backupMode.value === 'export' ? 'Exportar configuração' : 'Restaurar configuração' }}</h3>
          <button type="button" class="btn btn-ghost" :disabled="s.backupBusy.value" @click="closeBackup">✕</button>
        </div>
        <form class="cfg-modal-body" @submit.prevent="submitBackup">
          <p class="cfg-desc">
            {{ s.backupMode.value === 'export'
              ? 'A frase secreta protege o arquivo e não é armazenada pelo SECENTRAL. Guarde-a em local seguro.'
              : 'A restauração valida criptografia, integridade, estrutura do banco e a existência de um administrador ativo antes de reiniciar o Manager.' }}
          </p>
          <div v-if="s.backupMode.value === 'import'" class="cfg-field">
            <label for="backup-file">Arquivo de backup</label>
            <input id="backup-file" type="file" accept=".scbackup,application/vnd.secentral.backup+json" required @change="selectBackupFile" />
          </div>
          <div class="cfg-field">
            <label for="backup-passphrase">Frase secreta</label>
            <input id="backup-passphrase" v-model="backupPassphrase" type="password" required minlength="12" maxlength="128" autocomplete="new-password" />
          </div>
          <div class="cfg-field">
            <label for="backup-passphrase-confirm">Confirmar frase secreta</label>
            <input id="backup-passphrase-confirm" v-model="backupPassphraseConfirm" type="password" required minlength="12" maxlength="128" autocomplete="new-password" />
          </div>
          <div class="cfg-modal-footer" style="padding:0;border:0">
            <button type="button" class="btn btn-ghost" :disabled="s.backupBusy.value" @click="closeBackup">Cancelar</button>
            <button type="submit" :class="['btn', s.backupMode.value === 'import' ? 'btn-danger' : 'btn-primary']" :disabled="s.backupBusy.value">
              {{ s.backupBusy.value ? 'Processando…' : (s.backupMode.value === 'export' ? 'Gerar backup' : 'Validar e restaurar') }}
            </button>
          </div>
        </form>
      </div>
    </div>

    <UiConfirmDialog
      id="settings-confirm-dialog"
      :open="s.confirmOpen.value"
      :title="s.confirmTitle.value"
      :message="s.confirmMessage.value"
      :confirm-label="s.confirmLabel.value"
      :cancel-label="s.cancelLabel.value"
      :tone="s.confirmTone.value"
      @confirm="s.acceptConfirmation"
      @cancel="s.cancelConfirmation"
    />

    <!-- ── Toast ──────────────────────────────────────────── -->
    <div :class="['toast', s.toastTone.value, { show: s.toastVisible.value }]" role="status" aria-live="polite">{{ s.toastMessage.value }}</div>
  </div>
</template>

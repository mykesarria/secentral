import { computed, readonly, ref } from 'vue'
import { fetchSecuritySession, type SecuritySessionRole } from './security-session.api'

const role = ref<SecuritySessionRole>('readonly')
const username = ref('—')
const loaded = ref(false)
const loading = ref(false)
const error = ref('')

async function load() {
  if (loading.value || loaded.value) return
  loading.value = true
  try {
    const session = await fetchSecuritySession()
    role.value = session.role
    username.value = session.username
    loaded.value = true
    error.value = ''
  } catch (reason) {
    role.value = 'readonly'
    error.value = reason instanceof Error ? reason.message : 'Não foi possível confirmar as permissões da sessão.'
  } finally {
    loading.value = false
  }
}

export function useSecuritySession() {
  void load()
  const canScan = computed(() => role.value === 'admin' || role.value === 'operator')
  const canAdmin = computed(() => role.value === 'admin')
  const roleLabel = computed(() => role.value === 'admin' ? 'Administrador' : role.value === 'operator' ? 'Operador' : 'Somente leitura')
  return {
    role: readonly(role), username: readonly(username), loaded: readonly(loaded), loading: readonly(loading), error: readonly(error),
    canScan, canAdmin, roleLabel, reload: load,
  }
}

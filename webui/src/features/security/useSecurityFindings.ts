import { computed, onMounted, reactive, ref } from 'vue'
import { fetchSecurityFindings } from './security-findings.api'
import type { SecurityFindingFilters, SecurityFindingPage } from './security-findings.types'

const emptyPage = (): SecurityFindingPage => ({
  since: '', until: '', limit: 200, findings: [], truncated: false, generated_at: '',
})

export function useSecurityFindings() {
  const filters = reactive<SecurityFindingFilters>({
    source: 'all', class: 'all', severity: 'all', status: 'all', search: '', hours: 168,
  })
  const page = ref<SecurityFindingPage>(emptyPage())
  const loading = ref(false)
  const error = ref('')
  let requestSequence = 0

  const findings = computed(() => page.value.findings)
  const highCount = computed(() => findings.value.filter((item) => item.severity === 'high').length)
  const reviewCount = computed(() => findings.value.filter((item) => item.status === 'review_required').length)
  const blockedCount = computed(() => findings.value.filter((item) => item.status === 'blocked').length)
  const sourceCount = computed(() => new Set(findings.value.map((item) => item.source)).size)

  async function load() {
    const requestID = ++requestSequence
    loading.value = true
    const snapshot: SecurityFindingFilters = { ...filters }
    try {
      const next = await fetchSecurityFindings(snapshot)
      if (requestID !== requestSequence) return
      page.value = next
      error.value = ''
    } catch (reason) {
      if (requestID !== requestSequence) return
      error.value = reason instanceof Error ? reason.message : 'Falha ao carregar achados normalizados.'
    } finally {
      if (requestID === requestSequence) loading.value = false
    }
  }

  function formatTime(value: string): string {
    const timestamp = new Date(value)
    return Number.isNaN(timestamp.getTime())
      ? '—'
      : new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'short' }).format(timestamp)
  }

  function sourceLabel(value: string): string {
    return ({ suricata: 'Suricata', lynis: 'Lynis', chkrootkit: 'chkrootkit', scanners: 'Scanners locais' } as Record<string, string>)[value] || value
  }
  function classLabel(value: string): string {
    return ({ posture: 'Postura', compromise_indicator: 'Indício local', network_alert: 'Alerta de rede' } as Record<string, string>)[value] || value
  }
  function statusLabel(value: string): string {
    return ({ review_required: 'Revisar', advisory: 'Recomendação', incomplete: 'Incompleto', detected: 'Detectado', blocked: 'Bloqueado' } as Record<string, string>)[value] || value
  }
  function severityLabel(value: string): string {
    return ({ high: 'Alta', medium: 'Média', low: 'Baixa', info: 'Info' } as Record<string, string>)[value] || value
  }

  onMounted(() => { void load() })

  return {
    filters, page, findings, loading, error,
    highCount, reviewCount, blockedCount, sourceCount,
    load, formatTime, sourceLabel, classLabel, statusLabel, severityLabel,
  }
}

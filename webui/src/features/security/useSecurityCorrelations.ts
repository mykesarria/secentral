import { computed, onMounted, reactive, ref } from 'vue'
import { fetchSecurityCorrelations } from './security-correlations.api'
import type { SecurityCorrelationFilters, SecurityCorrelationPage } from './security-correlations.types'

const emptyPage = (): SecurityCorrelationPage => ({
  since: '', until: '', limit: 100, correlations: [], truncated: false, generated_at: '', source_errors: {},
})

export function useSecurityCorrelations() {
  const filters = reactive<SecurityCorrelationFilters>({ kind: 'all', severity: 'all', confidence: 'all', status: 'all', search: '', hours: 168 })
  const page = ref<SecurityCorrelationPage>(emptyPage())
  const loading = ref(false)
  const error = ref('')
  let requestSequence = 0

  const correlations = computed(() => page.value.correlations)
  const highCount = computed(() => correlations.value.filter((item) => item.severity === 'high').length)
  const containedCount = computed(() => correlations.value.filter((item) => item.status === 'contained').length)
  const highConfidenceCount = computed(() => correlations.value.filter((item) => item.confidence === 'high').length)

  async function load() {
    const requestID = ++requestSequence
    loading.value = true
    const snapshot: SecurityCorrelationFilters = { ...filters }
    try {
      const next = await fetchSecurityCorrelations(snapshot)
      if (requestID !== requestSequence) return
      page.value = next
      error.value = ''
    } catch (reason) {
      if (requestID !== requestSequence) return
      error.value = reason instanceof Error ? reason.message : 'Falha ao carregar correlações.'
    } finally {
      if (requestID === requestSequence) loading.value = false
    }
  }

  function formatTime(value: string): string {
    const date = new Date(value)
    return Number.isNaN(date.getTime()) ? '—' : new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'short' }).format(date)
  }
  function sourceLabel(value: string): string {
    return ({ suricata: 'Suricata', connections: 'Conexões', nftables: 'nftables', dns: 'DNS', tetragon: 'Tetragon', lynis: 'Lynis', chkrootkit: 'chkrootkit', scanners: 'Scanners locais' } as Record<string, string>)[value] || value
  }
  function confidenceLabel(value: string): string { return ({ high: 'Alta', medium: 'Média', low: 'Baixa' } as Record<string, string>)[value] || value }
  function severityLabel(value: string): string { return ({ high: 'Alta', medium: 'Média', low: 'Baixa', info: 'Info' } as Record<string, string>)[value] || value }
  function statusLabel(value: string): string { return value === 'contained' ? 'Contida' : 'Revisar' }
  function kindLabel(value: string): string { return value === 'network_activity' ? 'Atividade de rede' : 'Contexto do host' }

  onMounted(() => { void load() })
  return { filters, page, correlations, loading, error, highCount, containedCount, highConfidenceCount, load, formatTime, sourceLabel, confidenceLabel, severityLabel, statusLabel, kindLabel }
}

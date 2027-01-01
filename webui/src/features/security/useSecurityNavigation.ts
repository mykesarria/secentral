import { onBeforeUnmount, onMounted, ref } from 'vue'

import type { SecuritySection } from './types'
import { SECURITY_SECTION_EVENT, type SecuritySectionEventDetail } from './securityNavigation'

const sections = new Set<SecuritySection>(['overview', 'findings', 'correlations', 'tetragon', 'lynis', 'chkrootkit'])

function legacySectionFromLocation(): SecuritySection {
  const hash = window.location.hash
  const queryIndex = hash.indexOf('?')
  if (queryIndex < 0) return 'overview'
  const params = new URLSearchParams(hash.slice(queryIndex + 1))
  const section = params.get('section') as SecuritySection | null
  return section && sections.has(section) ? section : 'overview'
}

function normalizeSecurityURL() {
  const raw = window.location.hash.replace(/^#\/?/, '').split(/[?&]/, 1)[0]
  if (raw !== 'security' && raw !== 'tetragon') return
  if (window.location.hash !== '#/security') {
    window.history.replaceState(null, '', '#/security')
  }
}

export function useSecurityNavigation() {
  // Igual às subguias de Configuração: a seleção é estado local do componente.
  // O hash identifica apenas a página principal (#/security), não cada aba.
  const activeSection = ref<SecuritySection>(legacySectionFromLocation())

  function selectSection(section: SecuritySection) {
    activeSection.value = section
  }

  function onSectionRequest(event: Event) {
    const detail = (event as CustomEvent<SecuritySectionEventDetail>).detail
    if (!detail?.section || !sections.has(detail.section)) return
    selectSection(detail.section)
  }

  onMounted(() => {
    normalizeSecurityURL()
    window.addEventListener(SECURITY_SECTION_EVENT, onSectionRequest as EventListener)
  })

  onBeforeUnmount(() => {
    window.removeEventListener(SECURITY_SECTION_EVENT, onSectionRequest as EventListener)
  })

  return { activeSection, selectSection }
}

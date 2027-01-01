import type { SecuritySection } from './types'

export const SECURITY_SECTION_EVENT = 'secentral:security-section'

export interface SecuritySectionEventDetail {
  section: SecuritySection
}

function internalSecuritySection(source: string): SecuritySection | null {
  switch (source) {
    case 'tetragon': return 'tetragon'
    case 'lynis': return 'lynis'
    case 'chkrootkit': return 'chkrootkit'
    default: return null
  }
}

export function securitySourceTarget(source: string): string | null {
  // Fontes que já pertencem à Central trocam apenas a subguia local. A URL
  // continua #/security, como ocorre em Configuração. Somente módulos externos
  // precisam de uma rota principal própria.
  if (internalSecuritySection(source)) return null
  switch (source) {
    case 'suricata': return '/idsips'
    case 'nftables':
    case 'firewall': return '/firewall'
    case 'dns': return '/dns'
    case 'connections': return '/connections'
    default: return null
  }
}

export function canOpenSecuritySource(source: string): boolean {
  return internalSecuritySection(source) !== null || securitySourceTarget(source) !== null
}

export function openSecuritySource(source: string): boolean {
  const section = internalSecuritySection(source)
  if (section) {
    window.dispatchEvent(new CustomEvent<SecuritySectionEventDetail>(SECURITY_SECTION_EVENT, {
      detail: { section },
    }))
    return true
  }

  const target = securitySourceTarget(source)
  if (!target) return false
  window.location.hash = target
  return true
}

export function securitySourceActionLabel(source: string): string {
  switch (source) {
    case 'tetragon': return 'Abrir Tetragon'
    case 'lynis': return 'Abrir Lynis'
    case 'chkrootkit': return 'Abrir chkrootkit'
    case 'suricata': return 'Abrir IDS / IPS'
    case 'nftables':
    case 'firewall': return 'Abrir Firewall'
    case 'dns': return 'Abrir DNS'
    case 'connections': return 'Abrir Conexões'
    default: return 'Abrir origem'
  }
}

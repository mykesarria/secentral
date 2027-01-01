import { apiFetch, responseErrorMessage } from '@/shared/api/http'

export type SecuritySessionRole = 'admin' | 'operator' | 'readonly'

export interface SecuritySession {
  username: string
  role: SecuritySessionRole
}

export async function fetchSecuritySession(): Promise<SecuritySession> {
  const response = await apiFetch('/api/settings/session')
  if (!response.ok) throw new Error(await responseErrorMessage(response, 'Não foi possível confirmar as permissões da sessão.'))
  const payload = await response.json() as Record<string, unknown>
  const role = payload.role === 'admin' || payload.role === 'operator' ? payload.role : 'readonly'
  return {
    username: typeof payload.username === 'string' ? payload.username : '—',
    role,
  }
}

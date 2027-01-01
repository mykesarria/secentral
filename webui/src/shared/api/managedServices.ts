import { apiFetch, responseErrorMessage } from './http'

export type ManagedServiceAction = 'start' | 'stop' | 'restart'

export interface ManagedServiceActionResult {
  service: string
  unit: string
  action: ManagedServiceAction
  deferred?: boolean
}

export async function controlManagedService(
  id: string,
  action: ManagedServiceAction,
): Promise<ManagedServiceActionResult> {
  const response = await apiFetch(
    `/api/system/services/${encodeURIComponent(id)}/${encodeURIComponent(action)}`,
    { method: 'POST' },
  )
  if (!response.ok) {
    throw new Error(await responseErrorMessage(
      response,
      'Não foi possível alterar o estado do serviço.',
    ))
  }
  return await response.json() as ManagedServiceActionResult
}

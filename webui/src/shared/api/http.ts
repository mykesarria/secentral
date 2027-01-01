import {
  expireSession,
  refreshActiveSession,
  sessionCanRefresh,
} from '@/shared/auth/sessionActivity'

let sessionExpiryHandled = false

const TRANSIENT_NOTICE_DURATION = 45_000

function noticeTitle(path: string): string {
  if (path.includes('/api/ids/')) return 'Atualização do IDS/IPS concluída com avisos'
  if (path.includes('/api/blocklists')) return 'Atualização de listas concluída com avisos'
  return 'Operação concluída com avisos'
}

async function emitResponseNotices(response: Response, path: string, method: string) {
  if (!response.ok || method === 'GET') return
  const contentType = response.headers.get('Content-Type') ?? ''
  if (!contentType.includes('application/json')) return
  try {
    const payload = await response.clone().json() as { warnings?: unknown; warning?: unknown }
    const warnings = [
      ...(Array.isArray(payload.warnings) ? payload.warnings : []),
      ...(typeof payload.warning === 'string' ? [payload.warning] : []),
    ]
      .filter((value): value is string => typeof value === 'string')
      .map((value) => value.trim())
      .filter(Boolean)
    const messages = [...new Set(warnings)]
    if (!messages.length) return
    window.dispatchEvent(new CustomEvent('secentral:notice', {
      detail: {
        tone: 'warning',
        title: noticeTitle(path),
        messages,
        duration: TRANSIENT_NOTICE_DURATION,
        source: path,
      },
    }))
  } catch {
    // Notification extraction must never alter or delay the API contract.
  }
}

function handleExpiredSession(reason: 'idle' | 'session') {
  if (sessionExpiryHandled) return
  sessionExpiryHandled = true
  // A real navigation tears down every Vue timer, SSE stream and fallback
  // poller. The legacy in-place overlay kept the SPA mounted and generated an
  // endless stream of authenticated requests after the session expired.
  expireSession(reason)
}

async function request(path: string, options: RequestInit, headers: Headers): Promise<Response> {
  return fetch(path, {
    ...options,
    credentials: options.credentials ?? 'same-origin',
    headers,
  })
}

export async function apiFetch(
  path: string,
  options: RequestInit = {},
): Promise<Response> {
  if (sessionExpiryHandled) {
    throw new Error('session expired')
  }
  const headers = new Headers(options.headers)
  if (!headers.has('Content-Type') && !(options.body instanceof FormData)) {
    headers.set('Content-Type', 'application/json')
  }

  try {
    let response = await request(path, options, headers)
    if (response.status === 401) {
      const canRefresh = !path.startsWith('/api/auth/') && sessionCanRefresh()
      if (canRefresh && await refreshActiveSession()) {
        response = await request(path, options, headers)
      }
      if (response.status === 401) {
        handleExpiredSession(sessionCanRefresh() ? 'session' : 'idle')
        throw new Error('session expired')
      }
    }
    void emitResponseNotices(
      response,
      path,
      String(options.method || 'GET').toUpperCase(),
    )
    return response
  } catch (error) {
    if (!(error instanceof Error) || error.message !== 'session expired') {
      console.error('API Error:', error)
    }
    throw error
  }
}

export async function responseErrorMessage(
  response: Response,
  fallback: string,
): Promise<string> {
  try {
    const contentType = response.headers.get('Content-Type') ?? ''
    if (contentType.includes('application/json')) {
      const payload = (await response.json()) as { error?: string }
      return payload.error || fallback
    }
    const text = (await response.text()).trim()
    return text || fallback
  } catch {
    return fallback
  }
}

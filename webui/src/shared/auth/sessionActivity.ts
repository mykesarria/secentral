const IDLE_TIMEOUT_MS = 15 * 60 * 1000
const HEARTBEAT_INTERVAL_MS = 45 * 1000
const ACTIVE_REFRESH_WINDOW_MS = 2 * 60 * 1000
const REFRESH_MARKER_KEY = 'secentral.session.refreshed-at'
const REFRESH_LOCK_NAME = 'secentral-session-refresh'

type LockManagerLike = {
  request<T>(name: string, callback: () => Promise<T>): Promise<T>
}

let started = false
let expiring = false
let lastHumanActivity = 0
let lastHeartbeat = 0
let idleTimer: number | undefined
let heartbeatPromise: Promise<void> | null = null
let refreshPromise: Promise<boolean> | null = null

function now(): number {
  return Date.now()
}

function readRefreshMarker(): number {
  try {
    return Number(window.localStorage.getItem(REFRESH_MARKER_KEY)) || 0
  } catch {
    return 0
  }
}

function writeRefreshMarker(value: number): void {
  try {
    window.localStorage.setItem(REFRESH_MARKER_KEY, String(value))
  } catch {
    // The marker coordinates tabs only; session security does not depend on it.
  }
}

export function sessionHasRecentActivity(at = now()): boolean {
  return started && !expiring && at-lastHumanActivity < IDLE_TIMEOUT_MS
}

export function sessionCanRefresh(at = now()): boolean {
  return started && !expiring && at-lastHumanActivity < ACTIVE_REFRESH_WINDOW_MS
}

export function expireSession(reason: 'idle' | 'session' = 'session'): void {
  if (expiring) return
  expiring = true
  stopSessionActivity()
  const destination = `/?reason=${reason}`
  if (reason !== 'idle') {
    window.location.replace(destination)
    return
  }

  let navigated = false
  const navigate = () => {
    if (navigated) return
    navigated = true
    window.location.replace(destination)
  }
  window.setTimeout(navigate, 1_500)
  void fetch('/api/auth/logout', {
    method: 'POST',
    credentials: 'same-origin',
    keepalive: true,
  }).finally(navigate)
}

async function rawRefresh(): Promise<boolean> {
  try {
    const response = await fetch('/api/auth/refresh', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'X-SECENTRAL-User-Activity': '1' },
    })
    if (!response.ok) return false
    const refreshedAt = now()
    writeRefreshMarker(refreshedAt)
    lastHeartbeat = refreshedAt
    return true
  } catch {
    return false
  }
}

async function refreshWithCrossTabLock(): Promise<boolean> {
  const locks = (navigator as Navigator & { locks?: LockManagerLike }).locks
  if (!locks) return rawRefresh()
  return locks.request(REFRESH_LOCK_NAME, async () => {
    if (now()-readRefreshMarker() < 5_000) return true
    return rawRefresh()
  })
}

export async function refreshActiveSession(): Promise<boolean> {
  if (!sessionCanRefresh()) return false
  if (!refreshPromise) {
    refreshPromise = refreshWithCrossTabLock().finally(() => {
      refreshPromise = null
    })
  }
  return refreshPromise
}

async function postActivity(allowRefresh: boolean): Promise<Response | null> {
  try {
    const response = await fetch('/api/auth/activity', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'X-SECENTRAL-User-Activity': '1' },
    })
    if (response.status === 401 && allowRefresh && sessionCanRefresh()) {
      if (await refreshActiveSession()) return postActivity(false)
    }
    return response
  } catch {
    return null
  }
}

function sendActivityHeartbeat(): void {
  if (heartbeatPromise || !sessionHasRecentActivity()) return
  heartbeatPromise = (async () => {
    const response = await postActivity(true)
    if (response?.ok) {
      lastHeartbeat = now()
      return
    }
    if (response?.status === 401) expireSession('idle')
  })().finally(() => {
    heartbeatPromise = null
  })
}

function recordHumanActivity(event?: Event): void {
  if (event && 'isTrusted' in event && !event.isTrusted) return
  if (!started || expiring) return
  const observedAt = now()
  lastHumanActivity = observedAt
  if (observedAt-lastHeartbeat >= HEARTBEAT_INTERVAL_MS) sendActivityHeartbeat()
}

function recordVisibleActivity(): void {
  if (document.visibilityState === 'visible') recordHumanActivity()
}

export function startSessionActivity(): void {
  if (started) return
  started = true
  expiring = false
  lastHumanActivity = now()
  lastHeartbeat = 0

  document.addEventListener('pointerdown', recordHumanActivity, { passive: true })
  document.addEventListener('keydown', recordHumanActivity)
  document.addEventListener('wheel', recordHumanActivity, { passive: true })
  document.addEventListener('visibilitychange', recordVisibleActivity)
  window.addEventListener('hashchange', recordHumanActivity)
  window.addEventListener('focus', recordHumanActivity)

  idleTimer = window.setInterval(() => {
    if (!sessionHasRecentActivity()) expireSession('idle')
  }, 5_000)

  // Loading the authenticated application is itself an explicit navigation.
  // This also synchronizes an older still-valid access cookie with the new
  // server-side inactivity policy immediately after an upgrade or reload.
  sendActivityHeartbeat()
}

export function stopSessionActivity(): void {
  if (!started) return
  started = false
  document.removeEventListener('pointerdown', recordHumanActivity)
  document.removeEventListener('keydown', recordHumanActivity)
  document.removeEventListener('wheel', recordHumanActivity)
  document.removeEventListener('visibilitychange', recordVisibleActivity)
  window.removeEventListener('hashchange', recordHumanActivity)
  window.removeEventListener('focus', recordHumanActivity)
  if (idleTimer !== undefined) window.clearInterval(idleTimer)
  idleTimer = undefined
}

export const sessionPolicy = Object.freeze({
  idleTimeoutMs: IDLE_TIMEOUT_MS,
  heartbeatIntervalMs: HEARTBEAT_INTERVAL_MS,
  activeRefreshWindowMs: ACTIVE_REFRESH_WINDOW_MS,
})

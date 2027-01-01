import { readonly, ref } from 'vue'

import classicDarkThemeUrl from './themes/classic-dark.css?url&no-inline'
import modernDarkThemeUrl from './themes/modern-dark.css?url&no-inline'
import modernLightThemeUrl from './themes/modern-light.css?url&no-inline'

export type AppTheme = 'modern-dark' | 'modern-light' | 'classic-dark'
export type AppEffects = 'auto' | 'reduced'

const STORAGE_KEY = 'secentral.theme'
const EFFECTS_STORAGE_KEY = 'secentral.effects'
const DEFAULT_THEME: AppTheme = 'modern-dark'
const DEFAULT_EFFECTS: AppEffects = 'auto'
const THEME_LINK_ID = 'secentral-theme-stylesheet'
const supportedThemes = new Set<AppTheme>(['modern-dark', 'modern-light', 'classic-dark'])
const supportedEffects = new Set<AppEffects>(['auto', 'reduced'])
const themeAliases: Readonly<Record<string, AppTheme>> = Object.freeze({
  'modern-dark': 'modern-dark',
  refined: 'modern-dark',
  'modern-light': 'modern-light',
  light: 'modern-light',
  'classic-dark': 'classic-dark',
  classic: 'classic-dark',
  legacy: 'classic-dark',
  fallback: 'classic-dark',
})

/*
 * The URL form deliberately emits the theme files as independent assets.
 * Vite does not inject them into the base bundle, so only the active theme is
 * fetched. A newly selected theme is loaded first and activated only after its
 * stylesheet fires load; the previous theme remains fully rendered meanwhile.
 */
const themeAssetUrls: Readonly<Record<AppTheme, string>> = Object.freeze({
  'modern-dark': modernDarkThemeUrl,
  'modern-light': modernLightThemeUrl,
  'classic-dark': classicDarkThemeUrl,
})

const POINTER_SURFACE_SELECTOR = [
  '.card',
  '.cfg-card',
  '.cfg-svc-card',
  '.network-interface-card',
  '.network-summary-card',
  '.network-panel',
  '.conn-filter-card',
  '.conn-context-card',
  '.conn-analytics-card',
  '.conn-table-card',
  '.nat-table-card',
  '.fw-table-card',
  '.bl-card',
  '.mcard',
  '.stats-strip',
  '.fw-actionbar',
  '.dns-actionbar',
  '.cfg-actionbar',
  '.btn',
  '.ui-confirm-button',
  '.ui-datetime-button',
].join(',')

type StoredThemeResolution = {
  theme: AppTheme | null
  sourceKey: string | null
}

let pointerLightingInstalled = false
let pointerSurface: HTMLElement | null = null
let activeThemeLink: HTMLLinkElement | null = null
let themeRequestSequence = 0
let pendingThemeWarning = ''
let themeOrderObserver: MutationObserver | null = null
let themeOrderQueued = false

function isStylesheetNode(node: Node): boolean {
  return node instanceof HTMLStyleElement
    || (node instanceof HTMLLinkElement && node.rel === 'stylesheet')
}

function ensureThemeStylesheetLast(): void {
  themeOrderQueued = false
  const link = activeThemeLink
  if (!link || link.parentNode !== document.head) return

  const styleNodes = Array.from(document.head.children).filter((element) => (
    element instanceof HTMLStyleElement
    || (element instanceof HTMLLinkElement && element.rel === 'stylesheet')
  ))
  if (styleNodes.at(-1) !== link) document.head.appendChild(link)
}

function queueThemeStylesheetOrder(): void {
  if (themeOrderQueued) return
  themeOrderQueued = true
  queueMicrotask(ensureThemeStylesheetLast)
}

function installThemeStylesheetOrderGuard(): void {
  if (themeOrderObserver) return
  themeOrderObserver = new MutationObserver((records) => {
    if (records.some((record) => Array.from(record.addedNodes).some(isStylesheetNode))) {
      queueThemeStylesheetOrder()
    }
  })
  themeOrderObserver.observe(document.head, { childList: true })
}

const currentTheme = ref<AppTheme>(DEFAULT_THEME)
const currentEffects = ref<AppEffects>(DEFAULT_EFFECTS)
const themeLoading = ref(false)

function storedTheme(): StoredThemeResolution {
  try {
    for (const key of [STORAGE_KEY, 'secentral-theme', 'secentral-visual-mode']) {
      const value = window.localStorage.getItem(key)
      if (value && themeAliases[value]) return { theme: themeAliases[value], sourceKey: key }
    }
  } catch {
    // Storage can be unavailable in private/restricted contexts.
  }
  return { theme: null, sourceKey: null }
}

function detectedInitialTheme(): AppTheme {
  try {
    return window.matchMedia('(prefers-color-scheme: light)').matches
      ? 'modern-light'
      : 'modern-dark'
  } catch {
    return DEFAULT_THEME
  }
}

function storedEffects(): AppEffects {
  try {
    const value = window.localStorage.getItem(EFFECTS_STORAGE_KEY) as AppEffects | null
    return value && supportedEffects.has(value) ? value : DEFAULT_EFFECTS
  } catch {
    return DEFAULT_EFFECTS
  }
}

function pointerEffectsReduced(): boolean {
	if (currentEffects.value === 'reduced') return true
	return window.matchMedia('(prefers-reduced-motion: reduce)').matches
}

function clearPointerSurface(): void {
  pointerSurface?.style.removeProperty('--pointer-x')
  pointerSurface?.style.removeProperty('--pointer-y')
  pointerSurface = null
}

function installPointerLighting(): void {
  if (pointerLightingInstalled) return
  pointerLightingInstalled = true

  document.addEventListener('pointermove', (event) => {
    if (event.pointerType === 'touch' || pointerEffectsReduced()) {
      clearPointerSurface()
      return
    }
    const target = event.target instanceof Element
      ? event.target.closest<HTMLElement>(POINTER_SURFACE_SELECTOR)
      : null
    if (!target) {
      clearPointerSurface()
      return
    }
    if (pointerSurface && pointerSurface !== target) clearPointerSurface()
    pointerSurface = target
    const bounds = target.getBoundingClientRect()
    if (bounds.width <= 0 || bounds.height <= 0) return
    const x = Math.max(0, Math.min(100, ((event.clientX - bounds.left) / bounds.width) * 100))
    const y = Math.max(0, Math.min(100, ((event.clientY - bounds.top) / bounds.height) * 100))
    target.style.setProperty('--pointer-x', `${x.toFixed(2)}%`)
    target.style.setProperty('--pointer-y', `${y.toFixed(2)}%`)
  }, { passive: true })
  document.addEventListener('pointerleave', clearPointerSurface)
}

function persistTheme(theme: AppTheme): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, theme)
  } catch {
    // Theme still remains active for the current session.
  }
}

function dispatchThemeWarning(message: string): void {
  window.dispatchEvent(new CustomEvent('secentral:notice', {
    detail: {
      tone: 'warning',
      title: 'Tema da interface',
      message,
      duration: 45_000,
      source: 'theme',
    },
  }))
}

function removeThemeLink(link: HTMLLinkElement | null): void {
  if (!link) return
  if (link.parentNode) link.parentNode.removeChild(link)
}

function loadThemeStylesheet(theme: AppTheme): Promise<HTMLLinkElement> {
  const existing = document.querySelector<HTMLLinkElement>(`link[data-secentral-theme="${theme}"]`)
  if (existing?.sheet) return Promise.resolve(existing)

  return new Promise((resolve, reject) => {
    const link = existing || document.createElement('link')
    link.rel = 'stylesheet'
    link.href = themeAssetUrls[theme]
    link.dataset.secentralTheme = theme
    link.dataset.secentralThemePending = 'true'

    const cleanup = () => {
      link.onload = null
      link.onerror = null
      delete link.dataset.secentralThemePending
    }
    link.onload = () => {
      cleanup()
      resolve(link)
    }
    link.onerror = () => {
      cleanup()
      removeThemeLink(link)
      reject(new Error(`Falha ao carregar o tema ${theme}.`))
    }

    if (!existing) document.head.appendChild(link)
  })
}

async function activateTheme(
  theme: AppTheme,
  options: { persist: boolean; notifyFailure: boolean },
): Promise<boolean> {
  const safeTheme = supportedThemes.has(theme) ? theme : DEFAULT_THEME
  if (safeTheme === currentTheme.value && activeThemeLink?.sheet) {
    if (options.persist) persistTheme(safeTheme)
    return true
  }

  const requestId = ++themeRequestSequence
  themeLoading.value = true
  let nextLink: HTMLLinkElement | null = null
  try {
    nextLink = await loadThemeStylesheet(safeTheme)
    if (requestId !== themeRequestSequence) {
      if (nextLink !== activeThemeLink) removeThemeLink(nextLink)
      return false
    }

    const previousLink = activeThemeLink
    document.documentElement.dataset.theme = safeTheme
    currentTheme.value = safeTheme
    nextLink.id = THEME_LINK_ID
    activeThemeLink = nextLink
    queueThemeStylesheetOrder()

    if (previousLink && previousLink !== nextLink) {
      previousLink.removeAttribute('id')
      removeThemeLink(previousLink)
    }

    if (options.persist) persistTheme(safeTheme)
    window.dispatchEvent(new CustomEvent('secentral:theme-change', {
      detail: { theme: safeTheme },
    }))
    return true
  } catch {
    if (options.notifyFailure) {
      dispatchThemeWarning('O novo tema não pôde ser carregado. A aparência atual foi preservada.')
    }
    return false
  } finally {
    if (requestId === themeRequestSequence) themeLoading.value = false
  }
}

/**
 * Resolves the saved preference or, only when none exists, the OS/browser
 * color preference. The stylesheet is loaded before Vue mounts, preventing a
 * mixed-theme first paint. Modern Dark is the technical fallback.
 */
export async function applyInitialTheme(): Promise<AppTheme> {
  installThemeStylesheetOrderGuard()
  const saved = storedTheme()
  const requestedTheme = saved.theme || detectedInitialTheme()
  const effects = storedEffects()
  currentEffects.value = effects
  document.documentElement.dataset.effects = effects
  document.documentElement.dataset.theme = requestedTheme

  const requestedLoaded = await activateTheme(requestedTheme, {
    persist: false,
    notifyFailure: false,
  })

  if (!requestedLoaded && requestedTheme !== DEFAULT_THEME) {
    document.documentElement.dataset.theme = DEFAULT_THEME
    const fallbackLoaded = await activateTheme(DEFAULT_THEME, {
      persist: false,
      notifyFailure: false,
    })
    if (fallbackLoaded) {
      pendingThemeWarning = 'O tema salvo não pôde ser carregado. O Moderno escuro foi usado como fallback; sua preferência original foi mantida.'
    }
  }

  // Migrate aliases/old keys only after a successful canonical theme load.
  if (saved.theme && saved.sourceKey !== STORAGE_KEY && currentTheme.value === saved.theme) {
    persistTheme(saved.theme)
  }

  installPointerLighting()
  return currentTheme.value
}

export async function setAppTheme(theme: AppTheme): Promise<boolean> {
  return activateTheme(theme, { persist: true, notifyFailure: true })
}

export function setAppEffects(effects: AppEffects): void {
  const safeEffects = supportedEffects.has(effects) ? effects : DEFAULT_EFFECTS
  currentEffects.value = safeEffects
  document.documentElement.dataset.effects = safeEffects
  if (safeEffects === 'reduced') clearPointerSurface()
  try {
    window.localStorage.setItem(EFFECTS_STORAGE_KEY, safeEffects)
  } catch {
    // The selected effect level still applies to the current session.
  }
  window.dispatchEvent(new CustomEvent('secentral:effects-change', {
    detail: { effects: safeEffects },
  }))
}

export function flushPendingThemeNotice(): void {
  if (!pendingThemeWarning) return
  const message = pendingThemeWarning
  pendingThemeWarning = ''
  dispatchThemeWarning(message)
}

export function useAppTheme() {
  return {
    currentTheme: readonly(currentTheme),
    currentEffects: readonly(currentEffects),
    themeLoading: readonly(themeLoading),
    setTheme: setAppTheme,
    setEffects: setAppEffects,
  }
}

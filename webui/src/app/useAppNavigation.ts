import { computed, onBeforeUnmount, onMounted, ref } from 'vue'

import { isPageId, pages, type PageId } from './pageRegistry'

const SECURITY_PAGE_ID: PageId = 'tetragon'
const SECURITY_CANONICAL_ROUTE = 'security'
const SECURITY_LEGACY_ROUTE = 'tetragon'

function rawPageFromLocation(): string {
  return window.location.hash.replace(/^#\/?/, '').split(/[?&]/, 1)[0]
}

function pageFromRoute(raw: string): PageId | null {
  if (raw === SECURITY_CANONICAL_ROUTE || raw === SECURITY_LEGACY_ROUTE) {
    return SECURITY_PAGE_ID
  }
  return isPageId(raw) ? raw : null
}

function pageFromLocation(): PageId {
  return pageFromRoute(rawPageFromLocation()) ?? 'dashboard'
}

function routeForPage(page: PageId): string {
  return page === SECURITY_PAGE_ID ? SECURITY_CANONICAL_ROUTE : page
}

function hashQuerySuffix(): string {
  const queryIndex = window.location.hash.indexOf('?')
  return queryIndex >= 0 ? window.location.hash.slice(queryIndex) : ''
}

function normalizeSecurityAlias() {
  if (rawPageFromLocation() !== SECURITY_LEGACY_ROUTE) return
  window.history.replaceState(null, '', `#/${SECURITY_CANONICAL_ROUTE}${hashQuerySuffix()}`)
}

export function useAppNavigation() {
  const activePage = ref<PageId>(pageFromLocation())
  const activeDefinition = computed(() => pages[activePage.value])

  function syncFromLocation() {
    activePage.value = pageFromLocation()
    normalizeSecurityAlias()
  }

  function navigate(page: PageId, replace = false) {
    const route = routeForPage(page)
    const nextHash = `#/${route}`

    if (activePage.value === page) {
      if (page === SECURITY_PAGE_ID && rawPageFromLocation() !== SECURITY_CANONICAL_ROUTE) {
        window.history.replaceState(null, '', `${nextHash}${hashQuerySuffix()}`)
      }
      return
    }

    if (replace) {
      window.history.replaceState(null, '', nextHash)
      activePage.value = page
      return
    }
    window.location.hash = `/${route}`
  }

  onMounted(() => {
    window.addEventListener('hashchange', syncFromLocation)
    if (!window.location.hash || pageFromRoute(rawPageFromLocation()) === null) {
      window.history.replaceState(null, '', '#/dashboard')
      activePage.value = 'dashboard'
      return
    }
    normalizeSecurityAlias()
  })

  onBeforeUnmount(() => {
    window.removeEventListener('hashchange', syncFromLocation)
  })

  return {
    activePage,
    activeDefinition,
    navigate,
  }
}

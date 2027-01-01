(() => {
  'use strict'

  if (document.querySelector('meta[name="secentral-native-transient-notices"]')) return

  const NOTICE_EVENT = 'secentral:notice'
  const DEFAULT_DURATION = 45_000
  const MAX_NOTICES = 4
  const LEGACY_NOTICE_SELECTOR = [
    '.dns-inline-warning.dns-update-error',
    '#ids-resource-warn .ids-alert-warning',
  ].join(',')
  const timers = new Map()
  let sequence = 0

  function uniqueMessages(values) {
    return [...new Set((Array.isArray(values) ? values : [])
      .filter((value) => typeof value === 'string')
      .map((value) => value.trim())
      .filter(Boolean))]
  }

  function titleForPath(path) {
    if (path.includes('/api/ids/')) return 'Atualização do IDS/IPS concluída com avisos'
    if (path.includes('/api/blocklists')) return 'Atualização de listas concluída com avisos'
    return 'Operação concluída com avisos'
  }

  function ensureStack() {
    let stack = document.getElementById('secentral-transient-notices')
    if (stack) return stack
    const main = document.querySelector('.main')
    if (!main) return null
    stack = document.createElement('div')
    stack.id = 'secentral-transient-notices'
    stack.className = 'global-notice-stack secentral-fallback-notice-stack'
    stack.setAttribute('aria-live', 'polite')
    stack.setAttribute('aria-label', 'Avisos temporários')
    const topbar = main.querySelector(':scope > .topbar')
    if (topbar && topbar.nextSibling) main.insertBefore(stack, topbar.nextSibling)
    else if (topbar) topbar.after(stack)
    else main.prepend(stack)
    return stack
  }

  function removeNotice(notice) {
    if (!notice) return
    const timer = timers.get(notice.dataset.noticeId)
    if (timer) window.clearTimeout(timer)
    timers.delete(notice.dataset.noticeId)
    notice.classList.add('is-closing')
    window.setTimeout(() => notice.remove(), 180)
  }

  function scheduleNotice(notice, duration) {
    const id = notice.dataset.noticeId
    const previous = timers.get(id)
    if (previous) window.clearTimeout(previous)
    timers.set(id, window.setTimeout(() => removeNotice(notice), duration))
  }

  function renderNotice(detail = {}) {
    const messages = uniqueMessages([
      ...(Array.isArray(detail.messages) ? detail.messages : []),
      ...(typeof detail.message === 'string' ? [detail.message] : []),
    ])
    if (!messages.length) return
    const tone = detail.tone === 'info' ? 'info' : 'warning'
    const title = String(detail.title || (tone === 'info' ? 'Informação' : 'Operação concluída com avisos')).trim()
    const duration = Math.min(Math.max(Number(detail.duration) || DEFAULT_DURATION, 30_000), 60_000)
    const signature = `${tone}\u0000${title}\u0000${messages.join('\u0000')}`
    const stack = ensureStack()
    if (!stack) return

    const duplicate = [...stack.querySelectorAll('.global-notice')]
      .find((item) => item.dataset.noticeSignature === signature)
    if (duplicate) {
      scheduleNotice(duplicate, duration)
      return
    }

    const notice = document.createElement('article')
    notice.className = `global-notice is-${tone}`
    notice.setAttribute('role', 'status')
    notice.dataset.noticeId = `fallback-notice-${Date.now()}-${++sequence}`
    notice.dataset.noticeSignature = signature

    const copy = document.createElement('div')
    copy.className = 'global-notice-copy'
    const strong = document.createElement('strong')
    strong.textContent = title
    const first = document.createElement('span')
    first.textContent = messages[0]
    copy.append(strong, first)

    if (messages.length > 1) {
      const details = document.createElement('details')
      details.className = 'global-notice-details'
      const summary = document.createElement('summary')
      summary.textContent = `Ver ${messages.length - 1} detalhe(s) adicional(is)`
      const list = document.createElement('ul')
      for (const message of messages.slice(1)) {
        const item = document.createElement('li')
        item.textContent = message
        list.append(item)
      }
      details.append(summary, list)
      copy.append(details)
    }

    const close = document.createElement('button')
    close.type = 'button'
    close.className = 'global-notice-close'
    close.setAttribute('aria-label', 'Fechar aviso')
    close.title = 'Fechar aviso'
    close.textContent = '×'
    close.addEventListener('click', () => removeNotice(notice))

    notice.append(copy, close)
    stack.prepend(notice)
    while (stack.children.length > MAX_NOTICES) removeNotice(stack.lastElementChild)
    scheduleNotice(notice, duration)
  }

  window.addEventListener(NOTICE_EVENT, (event) => renderNotice(event.detail || {}))

  // Current embedded bundles predate the native notice center. Observe the two
  // operation-warning banners that can otherwise remain on screen indefinitely.
  // Health/error banners are deliberately excluded.
  function idsWarningIsTransient(message) {
    const text = String(message || '').toLowerCase()
    if (!text) return false
    const persistentHealth = [
      'net-daemon', 'não está instalado', 'nenhuma regra ativa', 'nfqueue',
      'não contém regras drop/reject', 'estado de falha', 'nenhuma fila será anexada',
      'estatísticas eve', 'não contabilizou pacotes', 'captura do suricata apresenta perda',
    ]
    if (persistentHealth.some((needle) => text.includes(needle))) return false
    return text.includes('fonte de regras') || text.includes('última atualização de regras') ||
      text.includes('catálogo') || text.includes('suricata-update') ||
      text.includes('fontes externas') || text.includes('fonte selecionada')
  }

  function legacyMessage(element) {
    const clone = element.cloneNode(true)
    clone.querySelectorAll('.secentral-notice-close').forEach((button) => button.remove())
    return (clone.textContent || '').trim()
  }

  function bindLegacyNotice(element) {
    if (!(element instanceof HTMLElement)) return
    const message = legacyMessage(element)
    const idsWarning = element.matches('#ids-resource-warn .ids-alert-warning')
    if (idsWarning && !idsWarningIsTransient(message)) return
    if (!idsWarning && !element.matches('.dns-inline-warning.dns-update-error')) return

    const previousMessage = element.dataset.secentralNoticeMessage
    if (previousMessage === message && element.dataset.secentralNoticeBound === '1') return
    element.dataset.secentralNoticeMessage = message
    element.dataset.secentralNoticeBound = '1'
    element.hidden = false
    element.classList.add('secentral-transient-inline-notice')

    // If the central notice generated from the mutating API response already
    // contains this message, suppress the legacy in-page duplicate.
    window.setTimeout(() => {
      const central = document.getElementById('secentral-transient-notices')
      const centralCopy = central?.textContent || ''
      const normalized = message.replace(/^Atenção\s*/i, '').trim()
      const dnsDuplicate = !idsWarning && Boolean(central?.querySelector('.global-notice'))
      if (dnsDuplicate || (normalized && centralCopy.includes(normalized))) {
        element.hidden = true
      }
    }, 250)

    let close = element.querySelector('.secentral-notice-close')
    if (!close) {
      close = document.createElement('button')
      close.type = 'button'
      close.className = 'secentral-notice-close'
      close.setAttribute('aria-label', 'Fechar aviso')
      close.title = 'Fechar aviso'
      close.textContent = '×'
      element.append(close)
    }
    close.addEventListener('click', () => { element.hidden = true }, { once: true })

    const oldTimer = Number(element.dataset.secentralNoticeTimer || 0)
    if (oldTimer) window.clearTimeout(oldTimer)
    const timer = window.setTimeout(() => { element.hidden = true }, DEFAULT_DURATION)
    element.dataset.secentralNoticeTimer = String(timer)
  }

  function scanLegacyNotices(root = document) {
    if (root instanceof Element && root.matches(LEGACY_NOTICE_SELECTOR)) bindLegacyNotice(root)
    root.querySelectorAll?.(LEGACY_NOTICE_SELECTOR).forEach(bindLegacyNotice)
  }

  const observer = new MutationObserver((records) => {
    for (const record of records) {
      if (record.type === 'characterData') {
        const parent = record.target.parentElement?.closest(LEGACY_NOTICE_SELECTOR)
        if (parent) bindLegacyNotice(parent)
        continue
      }
      for (const node of record.addedNodes) {
        if (node instanceof Element) scanLegacyNotices(node)
      }
    }
  })

  function startObserver() {
    if (!document.body) return
    scanLegacyNotices(document)
    observer.observe(document.body, { childList: true, subtree: true, characterData: true })
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', startObserver, { once: true })
  else startObserver()

  // Fallback bridge for the currently embedded bundle: observe successful
  // mutating API responses and surface `warning(s)` without altering the body
  // returned to the application.
  const originalFetch = window.fetch.bind(window)
  window.fetch = async function secTransientNoticeFetch(input, init = {}) {
    const response = await originalFetch(input, init)
    try {
      const method = String(init.method || (input instanceof Request ? input.method : 'GET')).toUpperCase()
      if (response.ok && method !== 'GET') {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
        const contentType = response.headers.get('Content-Type') || ''
        if (contentType.includes('application/json')) {
          void response.clone().json().then((payload) => {
            const messages = uniqueMessages([
              ...(Array.isArray(payload?.warnings) ? payload.warnings : []),
              ...(typeof payload?.warning === 'string' ? [payload.warning] : []),
            ])
            if (!messages.length) return
            renderNotice({
              tone: 'warning',
              title: titleForPath(url),
              messages,
              duration: DEFAULT_DURATION,
              source: url,
            })
          }).catch(() => {})
        }
      }
    } catch (_) {
      // The notice bridge must never affect the original request/response.
    }
    return response
  }
})()

(() => {
  'use strict'

  if (document.querySelector('meta[name="secentral-native-network-provisioning"]')) return

  const addressState = new Map()
  const originalFetch = window.fetch.bind(window)

  function splitAddresses(value) {
    return String(value || '').split(/[\s,;]+/).map((item) => item.trim()).filter(Boolean)
  }

  function requestURL(input) {
    if (typeof input === 'string') return input
    if (input instanceof URL) return input.toString()
    return input && typeof input.url === 'string' ? input.url : ''
  }

  window.fetch = async (input, init) => {
    const url = requestURL(input)
    const method = String((init && init.method) || (input && input.method) || 'GET').toUpperCase()
    if (method === 'PUT' && /\/api\/network\/interfaces\/[^/]+(?:\?.*)?$/.test(url) && !url.includes('/managed/')) {
      const name = decodeURIComponent(url.split('/api/network/interfaces/')[1].split('?')[0])
      const state = addressState.get(name)
      if (state && init && typeof init.body === 'string') {
        try {
          const payload = JSON.parse(init.body)
          payload.address_mode = state.mode
          payload.ipv4 = state.mode === 'static' ? splitAddresses(state.ipv4) : []
          payload.ipv6 = state.mode === 'static' ? splitAddresses(state.ipv6) : []
          init = { ...init, body: JSON.stringify(payload) }
        } catch (_) {}
      }
    }
    return originalFetch(input, init)
  }

  async function readOverview() {
    const response = await originalFetch('/api/network/overview', { credentials: 'same-origin' })
    if (!response.ok) throw new Error('overview unavailable')
    return response.json()
  }

  async function readManagementAccess() {
    const response = await originalFetch('/api/network/management-access', { credentials: 'same-origin' })
    if (!response.ok) return 'lan'
    const payload = await response.json()
    return payload.access === 'wan-lan' ? 'wan-lan' : 'lan'
  }

  function addStyle() {
    if (document.getElementById('secentral-network-provisioning-style')) return
    const style = document.createElement('style')
    style.id = 'secentral-network-provisioning-style'
    style.textContent = `
      .secentral-network-address-compat{grid-column:1/-1;display:grid;grid-template-columns:1fr 1fr;gap:10px}
      .secentral-network-address-compat .network-field-wide{grid-column:1/-1}
      .secentral-network-address-compat select{width:100%;min-height:36px;border:1px solid var(--border1);border-radius:var(--radius-md);background:var(--bg2);color:var(--text0);padding:7px 9px}
      .secentral-network-address-warning{grid-column:1/-1;padding:8px 10px;border:1px solid rgba(245,158,11,.25);border-radius:var(--radius-md);background:rgba(245,158,11,.06);color:var(--amber3);font-size:10px;line-height:1.45}
      .secentral-management-compat{display:grid;grid-template-columns:minmax(0,1fr) minmax(250px,360px);gap:18px;align-items:center;margin:0 0 12px;padding:13px 15px;border:1px solid var(--border1);border-radius:var(--radius-md);background:var(--bg1)}
      .secentral-management-compat strong{display:block;color:var(--text0);font-size:12.5px}.secentral-management-compat p{margin:3px 0 0;color:var(--text3);font-size:10.5px;line-height:1.45}
      .secentral-management-compat select{width:100%;min-height:36px;border:1px solid var(--border1);border-radius:var(--radius-md);background:var(--bg2);color:var(--text0);padding:7px 9px}
      .secentral-management-compat-status{display:block;margin-top:6px;color:var(--text3);font-size:9.5px}
      @media(max-width:760px){.secentral-network-address-compat,.secentral-management-compat{grid-template-columns:1fr}}
    `
    document.head.appendChild(style)
  }

  async function enhanceInterfaceModal(form) {
    if (!form || form.querySelector('.secentral-network-address-compat')) return
    const title = form.querySelector('.network-modal-title')
    if (!title || !title.textContent.includes('Configurar interface')) return
    const code = title.querySelector('code')
    const name = code && code.textContent ? code.textContent.trim() : ''
    if (!name) return

    const grid = form.querySelector('.network-form-grid')
    if (!grid) return
    const wrapper = document.createElement('div')
    wrapper.className = 'secentral-network-address-compat'
    wrapper.innerHTML = `
      <label class="network-field network-field-wide"><span>Gerenciamento de endereços</span>
        <select data-address-mode aria-label="Gerenciamento de endereços">
          <option value="system">Sistema / DHCP existente</option>
          <option value="static">Estático — SECENTRAL</option>
        </select>
        <small>No modo Sistema, o SECENTRAL não remove nem substitui endereços obtidos pelo sistema operacional.</small>
      </label>
      <label class="network-field" data-static-field><span>IPv4 estático (CIDR)</span><input data-ipv4 type="text" placeholder="192.168.1.1/24"><small>Separe múltiplos prefixos por vírgula.</small></label>
      <label class="network-field" data-static-field><span>IPv6 estático (opcional)</span><input data-ipv6 type="text" placeholder="fd00:1::1/64"><small>Link-local IPv6 é preservado automaticamente.</small></label>
      <div class="secentral-network-address-warning" data-static-field><strong>Atenção:</strong> ao salvar, os endereços globais atuais desta interface serão reconciliados com esta lista. Confirme que o novo IP continuará alcançável antes de aplicar remotamente.</div>
    `
    grid.appendChild(wrapper)

    const legacyNote = [...form.querySelectorAll('.network-alert')].find((node) => node.textContent.includes('Endereços de interfaces físicas continuam'))
    if (legacyNote) legacyNote.remove()

    const mode = wrapper.querySelector('[data-address-mode]')
    const ipv4 = wrapper.querySelector('[data-ipv4]')
    const ipv6 = wrapper.querySelector('[data-ipv6]')
    const staticFields = wrapper.querySelectorAll('[data-static-field]')
    function render() {
      const isStatic = mode.value === 'static'
      staticFields.forEach((node) => { node.hidden = !isStatic })
      ipv4.required = isStatic
      addressState.set(name, { mode: mode.value, ipv4: ipv4.value, ipv6: ipv6.value })
    }
    for (const control of [mode, ipv4, ipv6]) control.addEventListener('input', render)
    mode.addEventListener('change', render)

    try {
      const overview = await readOverview()
      const profile = overview.interface_profiles && overview.interface_profiles[name]
      const observed = (overview.interfaces || []).find((item) => item.name === name) || {}
      const selectedMode = profile && profile.address_mode === 'static' ? 'static' : 'system'
      mode.value = selectedMode
      ipv4.value = (selectedMode === 'static' ? (profile.ipv4 || []) : (observed.ipv4 || [])).join(', ')
      ipv6.value = (selectedMode === 'static' ? (profile.ipv6 || []) : (observed.ipv6 || []).filter((item) => !String(item).toLowerCase().startsWith('fe80:'))).join(', ')
    } catch (_) {}
    render()
  }

  async function enhanceManagementAccess() {
    const page = document.querySelector('#page-network')
    if (!page || page.querySelector('.secentral-management-compat')) return
    if (!page.classList.contains('active')) return
    let overview
    try { overview = await readOverview() } catch (_) { return }
    if (!overview || overview.mode !== 'gateway') return
    const context = page.querySelector('.network-interface-context')
    if (!context) return

    const box = document.createElement('div')
    box.className = 'secentral-management-compat'
    box.innerHTML = `
      <div><span class="network-context-eyebrow">ACESSO ADMINISTRATIVO</span><strong>Interfaces permitidas para o painel HTTPS</strong><p>WAN + LAN permite provisionamento e administração pela rede upstream. NAT/CGNAT anterior ao SECENTRAL continua exigindo encaminhamento externo.</p></div>
      <div><select aria-label="Acesso ao painel administrativo"><option value="wan-lan">WAN + LAN</option><option value="lan">Somente LAN</option></select><span class="secentral-management-compat-status" aria-live="polite"></span></div>
    `
    context.insertAdjacentElement('afterend', box)
    const select = box.querySelector('select')
    const status = box.querySelector('.secentral-management-compat-status')
    select.value = await readManagementAccess()
    status.textContent = select.value === 'wan-lan' ? 'Painel alcançável também pela WAN.' : 'Painel restrito à LAN.'
    select.addEventListener('change', async () => {
      const previous = select.value === 'wan-lan' ? 'lan' : 'wan-lan'
      select.disabled = true
      status.textContent = 'Aplicando política…'
      try {
        const response = await originalFetch('/api/network/management-access', {
          method: 'PUT', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ access: select.value }),
        })
        if (!response.ok) throw new Error('Não foi possível alterar a política.')
        status.textContent = select.value === 'wan-lan' ? 'Painel alcançável também pela WAN.' : 'Painel restrito à LAN.'
      } catch (error) {
        select.value = previous
        status.textContent = error instanceof Error ? error.message : 'Falha ao alterar a política.'
      } finally { select.disabled = false }
    })
  }

  function scan() {
    addStyle()
    document.querySelectorAll('form.network-modal').forEach((form) => { void enhanceInterfaceModal(form) })
    void enhanceManagementAccess()
  }

  const observer = new MutationObserver(scan)
  observer.observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ['class'] })
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', scan, { once: true })
  else scan()
})()

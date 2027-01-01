const endpoint = process.env.CDP_ENDPOINT || 'http://127.0.0.1:9223'
const base = process.argv[2] || 'http://terminal.local:4173/app/'

const target = await fetch(`${endpoint}/json/new?${encodeURIComponent(`${base}#/system`)}`, { method: 'PUT' }).then(async response => {
  if (!response.ok) throw new Error(`create target: ${response.status}`)
  return response.json()
})
const ws = new WebSocket(target.webSocketDebuggerUrl)
let sequence = 0
const pending = new Map()
const exceptions = []
function send(method, params = {}) {
  const id = ++sequence
  ws.send(JSON.stringify({ id, method, params }))
  return new Promise((resolve, reject) => pending.set(id, { resolve, reject, method }))
}
await new Promise((resolve, reject) => {
  ws.addEventListener('open', resolve, { once: true })
  ws.addEventListener('error', reject, { once: true })
})
ws.addEventListener('message', event => {
  const message = JSON.parse(event.data)
  if (message.id) {
    const item = pending.get(message.id)
    if (!item) return
    pending.delete(message.id)
    if (message.error) item.reject(new Error(`${item.method}: ${message.error.message}`))
    else item.resolve(message.result)
    return
  }
  if (message.method === 'Runtime.exceptionThrown') {
    exceptions.push(message.params.exceptionDetails?.text || 'unknown exception')
  }
})
await send('Page.enable')
await send('Runtime.enable')
await new Promise(resolve => setTimeout(resolve, 1800))

async function evaluate(expression) {
  const result = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true })
  return result.result.value
}

async function selectTheme(label) {
  return evaluate(`(async () => {
    const cards = [...document.querySelectorAll('.cfg-card')]
    const card = cards.find(item => item.textContent?.includes('Aparência'))
    const trigger = card?.querySelector('.ui-select-trigger')
    if (!trigger) return { ok: false, reason: 'theme trigger not found' }
    trigger.click()
    await new Promise(r => setTimeout(r, 100))
    const option = [...document.querySelectorAll('[role="option"]')].find(item => item.textContent?.trim() === ${JSON.stringify(label)})
    if (!option) return { ok: false, reason: 'theme option not found' }
    option.click()
    await new Promise(r => setTimeout(r, 450))
    return {
      ok: true,
      theme: document.documentElement.dataset.theme,
      stored: localStorage.getItem('secentral.theme'),
    }
  })()`)
}

async function selectEffects(label) {
  return evaluate(`(async () => {
    const fields = [...document.querySelectorAll('.cfg-field')]
    const field = fields.find(item => item.querySelector('label')?.textContent?.includes('Efeitos visuais'))
    const trigger = field?.querySelector('.ui-select-trigger')
    if (!trigger) return { ok: false, reason: 'effects trigger not found' }
    trigger.click()
    await new Promise(r => setTimeout(r, 100))
    const option = [...document.querySelectorAll('[role="option"]')].find(item => item.textContent?.trim() === ${JSON.stringify(label)})
    if (!option) return { ok: false, reason: 'effects option not found' }
    option.click()
    await new Promise(r => setTimeout(r, 250))
    return {
      ok: true,
      effects: document.documentElement.dataset.effects,
      stored: localStorage.getItem('secentral.effects'),
    }
  })()`)
}

const classic = await selectTheme('Clássico SECENTRAL — tema original')
const light = await selectTheme('Moderno claro — Fluent')
const modern = await selectTheme('Moderno escuro — padrão')
const reduced = await selectEffects('Reduzidos — sem transparência ou movimento')
const automatic = await selectEffects('Automáticos — seguem o sistema')
await send('Page.navigate', { url: `${base}#/firewall` })
await new Promise(resolve => setTimeout(resolve, 1600))
const styles = await evaluate(`(() => {
  const primary = document.querySelector('.btn-primary')
  const probe = document.createElement('button'); probe.className = 'btn'; probe.textContent = 'Probe'; probe.style.position = 'fixed'; probe.style.left = '-9999px'; document.body.appendChild(probe); const secondary = probe
  const tag = document.querySelector('.pill-err,.badge-drop')
  const th = document.querySelector('thead th,.tbl th')
  const td = document.querySelector('tbody td,.tbl td')
  const style = element => element ? getComputedStyle(element) : null
  const p = style(primary)
  const s = style(secondary)
  const t = style(tag)
  const h = style(th)
  const d = style(td)
  const output = {
    theme: document.documentElement.dataset.theme,
    primary: p && { backgroundImage: p.backgroundImage, boxShadow: p.boxShadow, color: p.color },
    secondary: s && { backgroundImage: s.backgroundImage, boxShadow: s.boxShadow, color: s.color },
    tag: t && { backgroundColor: t.backgroundColor, color: t.color },
    table: h && d && { header: h.backgroundColor, row: d.backgroundColor, separated: h.backgroundColor !== d.backgroundColor },
  }; probe.remove(); return output
})()`)

const failures = []
if (!classic.ok || classic.theme !== 'classic-dark' || classic.stored !== 'classic-dark') failures.push('classic theme selection failed')
if (!light.ok || light.theme !== 'modern-light' || light.stored !== 'modern-light') failures.push('light theme selection failed')
if (!modern.ok || modern.theme !== 'modern-dark' || modern.stored !== 'modern-dark') failures.push('modern theme selection failed')
if (!reduced.ok || reduced.effects !== 'reduced' || reduced.stored !== 'reduced') failures.push('reduced effects selection failed')
if (!automatic.ok || automatic.effects !== 'auto' || automatic.stored !== 'auto') failures.push('automatic effects selection failed')
if (!styles.primary?.backgroundImage?.includes('gradient')) failures.push('primary button has no gradient lighting')
if (!styles.primary?.boxShadow || styles.primary.boxShadow === 'none') failures.push('primary button has no depth shadow')
if (!styles.secondary?.backgroundImage?.includes('gradient')) failures.push('secondary button has no gradient lighting')
if (!styles.table?.separated) failures.push('table header and rows use the same visual plane')
if (exceptions.length) failures.push(...exceptions)

const report = { classic, light, modern, reduced, automatic, styles, exceptions, failures }
console.log(JSON.stringify(report, null, 2))
await fetch(`${endpoint}/json/close/${target.id}`)
ws.close()
if (failures.length) process.exitCode = 1

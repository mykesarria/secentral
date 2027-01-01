const endpoint = process.env.CDP_ENDPOINT || 'http://127.0.0.1:9225'
const base = process.argv[2] || 'http://terminal.local:4173/'
const routes = ['dashboard','firewall','nat','connections','dns','idsips','tetragon','network','system','logs']

const target = await fetch(`${endpoint}/json/new?${encodeURIComponent(base)}`, { method: 'PUT' }).then(async r => {
  if (!r.ok) throw new Error(`create target: ${r.status}`)
  return r.json()
})
const ws = new WebSocket(target.webSocketDebuggerUrl)
let seq = 0
const pending = new Map()
const errors = []
const expectedApiFailures = []
function send(method, params = {}) {
  const id = ++seq
  ws.send(JSON.stringify({ id, method, params }))
  return new Promise((resolve, reject) => pending.set(id, { resolve, reject, method }))
}
await new Promise((resolve, reject) => {
  ws.addEventListener('open', resolve, { once: true })
  ws.addEventListener('error', reject, { once: true })
})
ws.addEventListener('message', event => {
  const msg = JSON.parse(event.data)
  if (msg.id) {
    const item = pending.get(msg.id)
    if (!item) return
    pending.delete(msg.id)
    if (msg.error) item.reject(new Error(`${item.method}: ${msg.error.message}`))
    else item.resolve(msg.result)
    return
  }
  if (msg.method === 'Runtime.exceptionThrown') errors.push({ type: 'exception', detail: msg.params.exceptionDetails?.text || 'unknown' })
  if (msg.method === 'Network.responseReceived' && msg.params.response?.status >= 400) {
    const item = { status: msg.params.response.status, url: msg.params.response.url }
    if (item.url.includes('/api/')) expectedApiFailures.push(item)
    else errors.push({ type: 'http', detail: `${item.status} ${item.url}` })
  }
})
await send('Page.enable')
await send('Runtime.enable')
await send('Log.enable')
await send('Network.enable')
await send('Emulation.setDeviceMetricsOverride', { width: 1648, height: 900, deviceScaleFactor: 1, mobile: false })
const results = []
for (const route of routes) {
  await send('Page.navigate', { url: `${base}#/${route}` })
  await new Promise(r => setTimeout(r, 1700))
  const result = await send('Runtime.evaluate', {
    expression: `(() => {
      const root = document.querySelector('.page')
      const visibleButtons = [...document.querySelectorAll('button')].filter(el => {
        const r = el.getBoundingClientRect(); const s = getComputedStyle(el)
        return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none'
      })
      const primary = visibleButtons.filter(el => el.classList.contains('btn-primary') || el.classList.contains('dashboard-update-button-primary'))
      const status = [...document.querySelectorAll('.pill,.badge')].filter(el => el.getBoundingClientRect().width > 0)
      return { title: document.title, root: root?.id || null, visibleButtons: visibleButtons.length, primaryButtons: primary.length, statusElements: status.length }
    })()`,
    returnByValue: true,
  })
  results.push({ route, ...result.result.value })
}
console.log(JSON.stringify({ results, errors, expectedApiFailures: expectedApiFailures.length }, null, 2))
await fetch(`${endpoint}/json/close/${target.id}`)
ws.close()
if (errors.some(e => e.type === 'exception' || e.type === 'error')) process.exitCode = 1

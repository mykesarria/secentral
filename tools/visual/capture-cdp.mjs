import fs from 'node:fs/promises'

const [,, url, output, widthArg='1648', heightArg='900'] = process.argv
if (!url || !output) {
  console.error('usage: node capture-cdp.mjs <url> <output.png> [width] [height]')
  process.exit(2)
}
const width = Number(widthArg)
const height = Number(heightArg)
const endpoint = process.env.CDP_ENDPOINT || 'http://127.0.0.1:9223'
const target = await fetch(`${endpoint}/json/new?${encodeURIComponent(url)}`, { method: 'PUT' }).then(r => {
  if (!r.ok) throw new Error(`create target: ${r.status}`)
  return r.json()
})

const ws = new WebSocket(target.webSocketDebuggerUrl)
let seq = 0
const pending = new Map()
const events = new Map()

function waitEvent(name, timeout = 15000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`timeout waiting ${name}`)), timeout)
    const list = events.get(name) || []
    list.push((payload) => { clearTimeout(timer); resolve(payload) })
    events.set(name, list)
  })
}

function send(method, params = {}) {
  const id = ++seq
  ws.send(JSON.stringify({ id, method, params }))
  return new Promise((resolve, reject) => pending.set(id, { resolve, reject, method }))
}

await new Promise((resolve, reject) => {
  ws.addEventListener('open', resolve, { once: true })
  ws.addEventListener('error', reject, { once: true })
})

ws.addEventListener('message', (event) => {
  const msg = JSON.parse(event.data)
  if (msg.id) {
    const item = pending.get(msg.id)
    if (!item) return
    pending.delete(msg.id)
    if (msg.error) item.reject(new Error(`${item.method}: ${msg.error.message}`))
    else item.resolve(msg.result)
    return
  }
  if (msg.method) {
    const list = events.get(msg.method)
    if (list?.length) {
      const listener = list.shift()
      listener(msg.params)
    }
  }
})

await send('Page.enable')
await send('Runtime.enable')
await send('Emulation.setDeviceMetricsOverride', {
  width, height, deviceScaleFactor: 1, mobile: false,
  screenWidth: width, screenHeight: height,
})
const loaded = waitEvent('Page.loadEventFired', 20000).catch(() => null)
await send('Page.navigate', { url })
await loaded
await new Promise(resolve => setTimeout(resolve, 3500))
if (process.env.CDP_EVAL_BEFORE) {
  await send('Runtime.evaluate', {
    expression: process.env.CDP_EVAL_BEFORE,
    awaitPromise: true,
  })
  await new Promise(resolve => setTimeout(resolve, Number(process.env.CDP_WAIT_AFTER || 700)))
}
await send('Runtime.evaluate', {
  expression: `new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))`,
  awaitPromise: true,
})
const shot = await send('Page.captureScreenshot', {
  format: 'png', fromSurface: true, captureBeyondViewport: false,
})
await fs.writeFile(output, Buffer.from(shot.data, 'base64'))
await fetch(`${endpoint}/json/close/${target.id}`)
ws.close()
console.log(output)

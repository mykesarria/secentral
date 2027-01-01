import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

const directory = path.dirname(fileURLToPath(import.meta.url))
const presentationPath = path.resolve(directory, '../../src/features/logs/auditPresentation.ts')
const presentationSource = await readFile(presentationPath, 'utf8')
const compiledPresentation = ts.transpileModule(presentationSource, {
  compilerOptions: {
    module: ts.ModuleKind.ESNext,
    target: ts.ScriptTarget.ES2022,
  },
  fileName: presentationPath,
}).outputText
const presentationURL = `data:text/javascript;base64,${Buffer.from(compiledPresentation).toString('base64')}`
const { auditEventPresentation } = await import(presentationURL)

const request = auditEventPresentation({
  id: 'request-1',
  timestamp: '2026-08-11T21:22:58.247Z',
  source: 'journal',
  level: 'info',
  service: 'manager',
  category: 'service',
  message: JSON.stringify({
    time: '2026-08-11T17:22:58.247-04:00',
    level: 'INFO',
    msg: 'request',
    method: 'GET',
    path: '/api/audit/overview',
    status: 200,
    remote: '192.168.122.1:50626',
    duration_ms: 28,
  }),
})
assert.equal(request.title, 'Visão geral da Auditoria atualizada')
assert.deepEqual(request.meta, [
  'GET /api/audit/overview',
  '200 OK',
  '28 ms',
  'IP 192.168.122.1',
])
assert.ok(request.rawMessage?.startsWith('{'))
assert.equal(request.hasDetails, true)

const privileged = auditEventPresentation({
  id: 'ipc-1',
  timestamp: '2026-08-11T21:14:39.890Z',
  source: 'journal',
  level: 'info',
  service: 'netdaemon',
  category: 'service',
  message: JSON.stringify({
    time: '2026-08-11T17:14:39.890-04:00',
    level: 'INFO',
    msg: 'privileged IPC action',
    req_id: 'request-123',
    action: 'update_suricata_rules',
  }),
})
assert.equal(
  privileged.title,
  'Atualização privilegiada das assinaturas enviada ao Net-Daemon',
)
assert.ok(privileged.details.some((detail) => detail.key === 'Correlação'))

const systemd = auditEventPresentation({
  id: 'systemd-1',
  timestamp: '2026-08-11T21:14:38.000Z',
  source: 'journal',
  level: 'info',
  service: 'system',
  category: 'service',
  message: 'Started suricata.service - Suricata IDS/IDP daemon.',
})
assert.equal(systemd.title, 'Serviço Suricata iniciado')
assert.equal(systemd.rawMessage, 'Started suricata.service - Suricata IDS/IDP daemon.')

const panel = auditEventPresentation({
  id: 'panel-1',
  timestamp: '2026-08-11T21:14:39.000Z',
  source: 'panel',
  level: 'info',
  service: 'suricata',
  category: 'command',
  action: 'ids.rules.update',
  outcome: 'success',
  message: 'Assinaturas do IDS/IPS atualizadas: suricata',
})
assert.equal(panel.title, 'Assinaturas do IDS/IPS atualizadas: suricata')
assert.equal(panel.meta[0], 'IDS/IPS · assinaturas atualizadas')

console.log('Audit presentation behavior verified with real CSV event shapes')

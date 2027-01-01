import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

const directory = path.dirname(fileURLToPath(import.meta.url))
const normalizerPath = path.resolve(
  directory,
  '../../src/features/connections/connections.utils.ts',
)
const normalizerSource = await readFile(normalizerPath, 'utf8')
// This contract exercises the identity normalizer only. CSV encoding is
// covered independently, and its shared alias cannot be resolved from a data:
// URL by Node's module loader.
const identitySource = normalizerSource.replace(
  "export { csvCell } from '@/shared/utils/csv'\n",
  '',
)
const compiledNormalizer = ts.transpileModule(identitySource, {
  compilerOptions: {
    module: ts.ModuleKind.ESNext,
    target: ts.ScriptTarget.ES2022,
  },
  fileName: normalizerPath,
}).outputText
const normalizerURL = `data:text/javascript;base64,${Buffer.from(compiledNormalizer).toString('base64')}`
const { normalizeConnection, hostSourceLabel } = await import(normalizerURL)

const synthetic = normalizeConnection({
  direction: 'inbound',
  protocol: 'tcp',
  src: '192.168.122.1',
  src_port: '44854',
  dst: '192.168.122.10',
  dst_port: '8080',
  dst_host: '_gateway',
  dns_source: 'ptr',
  dns_confidence: 'low',
}, 'host')
assert.equal(synthetic.remote_host, '', 'synthetic PTR leaked into remote hostname')
assert.equal(synthetic.domain, '', 'synthetic PTR leaked into DNS domain')
assert.equal(synthetic.remote_ip, '192.168.122.1')

const dhcp = normalizeConnection({
  direction: 'inbound',
  protocol: 'tcp',
  src: '192.168.122.50',
  dst: '192.168.122.10',
  dst_port: '22',
  remote_host: 'notebook-ti',
  remote_host_source: 'dhcp',
  remote_host_confidence: 'high',
  local_host: 'firewall-jru',
  process_name: 'sshd',
}, 'host')
assert.equal(dhcp.remote_host, 'notebook-ti')
assert.equal(dhcp.domain, '')
assert.equal(hostSourceLabel(dhcp), 'Lease DHCP')
assert.equal(dhcp.local_host, 'firewall-jru')
assert.equal(dhcp.process_name, 'sshd')

const observedDomain = normalizeConnection({
  direction: 'outbound',
  protocol: 'tcp',
  src: '192.168.122.10',
  dst: '203.0.113.10',
  dst_port: '443',
  domain: 'portal.example',
  dns_source: 'dnstap',
  dns_confidence: 'high',
}, 'host')
assert.equal(observedDomain.domain, 'portal.example')
assert.equal(observedDomain.remote_host, '')
assert.equal(observedDomain.dns_source, 'dnstap')

const legacyHost = normalizeConnection({
  direction: 'inbound',
  protocol: 'tcp',
  src: '192.168.122.60',
  dst: '192.168.122.10',
  dst_port: '22',
  dst_host: 'servidor-arquivos',
  dns_source: 'dhcp',
  dns_confidence: 'high',
}, 'host')
assert.equal(legacyHost.remote_host, 'servidor-arquivos')
assert.equal(legacyHost.domain, '')
assert.equal(legacyHost.dns_source, '')

console.log('Connections identity source behavior verified: synthetic PTR rejection, hostname/domain separation and legacy compatibility')

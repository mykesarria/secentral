import { apiFetch, responseErrorMessage } from '@/shared/api/http'
import type {
  VPNControlAction,
  VPNOverview,
  VPNPeerProvisionForm,
  VPNPeerProvisionResponse,
  WireGuardConfigPayload,
} from './types'

async function expectOK(response: Response, fallback: string): Promise<Response> {
  if (!response.ok) throw new Error(await responseErrorMessage(response, fallback))
  return response
}

function objectValue(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown>
    : {}
}

function stringValue(value: unknown): string {
  return typeof value === 'string' ? value : ''
}

function optionalString(value: unknown): string | undefined {
  const normalized = stringValue(value)
  return normalized || undefined
}

function stringList(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : []
}

function numberValue(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : 0
}

function normalizePeer(value: unknown): VPNOverview['peers'][number] {
  const peer = objectValue(value)
  return {
    id: stringValue(peer.id),
    name: stringValue(peer.name),
    mode: peer.mode === 'site_to_site' ? 'site_to_site' : 'remote_access',
    public_key: stringValue(peer.public_key),
    endpoint: optionalString(peer.endpoint),
    allowed_ips: stringList(peer.allowed_ips),
    access_networks: stringList(peer.access_networks),
    internet_access: peer.internet_access === true,
    persistent_keepalive: numberValue(peer.persistent_keepalive),
    connected: peer.connected === true,
    latest_handshake: optionalString(peer.latest_handshake),
    receive_bytes: numberValue(peer.receive_bytes),
    transmit_bytes: numberValue(peer.transmit_bytes),
  }
}

export function normalizeVPNOverview(value: unknown): VPNOverview {
  const overview = objectValue(value)
  return {
    backend: 'wireguard',
    operating_mode: overview.operating_mode === 'gateway' ? 'gateway' : 'host',
    installed: overview.installed === true,
    version: optionalString(overview.version),
    configured: overview.configured === true,
    enabled: overview.enabled === true,
    active: overview.active === true,
    service_status: stringValue(overview.service_status) || 'unknown',
    interface_name: stringValue(overview.interface_name) || 'secentral-wg0',
    public_key: optionalString(overview.public_key),
    public_endpoint: optionalString(overview.public_endpoint),
    ingress_interface: optionalString(overview.ingress_interface),
    addresses: stringList(overview.addresses),
    listen_port: numberValue(overview.listen_port),
    mtu: numberValue(overview.mtu),
    dns: stringList(overview.dns),
    peers: Array.isArray(overview.peers) ? overview.peers.map(normalizePeer) : [],
    routes: stringList(overview.routes),
    receive_errors: numberValue(overview.receive_errors),
    transmit_errors: numberValue(overview.transmit_errors),
    default_route_guard: overview.default_route_guard !== false,
    firewall_ready: overview.firewall_ready === true,
    forwarding_ready: overview.forwarding_ready === true,
    remote_access_ready: overview.remote_access_ready === true,
    observed_at: stringValue(overview.observed_at),
    issues: stringList(overview.issues),
  }
}

async function readVPNOverview(response: Response): Promise<VPNOverview> {
  return normalizeVPNOverview(await response.json())
}

export async function fetchVPNOverview(): Promise<VPNOverview> {
  const response = await expectOK(
    await apiFetch('/api/vpn/overview'),
    'Não foi possível ler o estado da VPN.',
  )
  return await readVPNOverview(response)
}

export async function saveVPNConfig(config: WireGuardConfigPayload): Promise<VPNOverview> {
  const response = await expectOK(
    await apiFetch('/api/vpn/config', { method: 'PUT', body: JSON.stringify(config) }),
    'Não foi possível aplicar a configuração WireGuard.',
  )
  return await readVPNOverview(response)
}

export async function controlVPN(action: VPNControlAction): Promise<VPNOverview> {
  const response = await expectOK(
    await apiFetch(`/api/vpn/control/${action}`, { method: 'POST' }),
    'Não foi possível alterar o estado da VPN.',
  )
  return await readVPNOverview(response)
}

export async function provisionVPNPeer(form: VPNPeerProvisionForm): Promise<VPNPeerProvisionResponse> {
  const response = await expectOK(
    await apiFetch('/api/vpn/peers/provision', {
      method: 'POST',
      body: JSON.stringify({
        id: form.id.trim(), name: form.name.trim(), mode: form.mode, address: form.address.trim(),
        remote_networks: form.remoteNetworks.split(/[\n,]/).map((item) => item.trim()).filter(Boolean),
        access_networks: [...form.accessNetworks], internet_access: form.internetAccess,
        persistent_keepalive: Number(form.persistentKeepalive) || 0,
      }),
    }),
    'Não foi possível criar o cliente VPN.',
  )
  const payload = objectValue(await response.json())
  return {
    overview: normalizeVPNOverview(payload.overview),
    client_config: stringValue(payload.client_config),
    file_name: stringValue(payload.file_name) || 'secentral-client.conf',
    one_time: payload.one_time === true,
  }
}

export type VPNTab = 'overview' | 'configuration' | 'peers' | 'test'
export type VPNControlAction = 'enable' | 'disable' | 'start' | 'stop' | 'restart'
export type VPNPeerMode = 'remote_access' | 'site_to_site'

export interface WireGuardPeerRuntime {
  id: string
  name: string
  mode: VPNPeerMode
  public_key: string
  endpoint?: string
  allowed_ips: string[]
  access_networks: string[]
  internet_access: boolean
  persistent_keepalive: number
  connected: boolean
  latest_handshake?: string
  receive_bytes: number
  transmit_bytes: number
}

export interface VPNOverview {
  backend: 'wireguard'
  operating_mode: 'host' | 'gateway'
  installed: boolean
  version?: string
  configured: boolean
  enabled: boolean
  active: boolean
  service_status: string
  interface_name: string
  public_key?: string
  public_endpoint?: string
  ingress_interface?: string
  addresses: string[]
  listen_port?: number
  mtu?: number
  dns?: string[]
  peers: WireGuardPeerRuntime[]
  routes: string[]
  receive_errors: number
  transmit_errors: number
  default_route_guard: boolean
  firewall_ready: boolean
  forwarding_ready: boolean
  remote_access_ready: boolean
  observed_at: string
  issues: string[]
}

export interface WireGuardPeerForm {
  id: string
  name: string
  mode: VPNPeerMode
  publicKey: string
  endpoint: string
  allowedIPs: string
  accessNetworks: string
  internetAccess: boolean
  persistentKeepalive: number
}

export interface WireGuardForm {
  addresses: string
  publicEndpoint: string
  listenPort: number
  mtu: number
  dns: string
  enabled: boolean
  peers: WireGuardPeerForm[]
}

export interface WireGuardConfigPayload {
  backend: 'wireguard'
  interface_name: 'secentral-wg0'
  addresses: string[]
  public_endpoint: string
  listen_port: number
  mtu: number
  dns: string[]
  enabled: boolean
  peers: Array<{
    id: string
    name: string
    mode: VPNPeerMode
    public_key: string
    endpoint?: string
    allowed_ips: string[]
    access_networks: string[]
    internet_access: boolean
    persistent_keepalive: number
  }>
}

export interface VPNAccessNetworkOption {
  interfaceName: string
  label: string
  role: string
  network: string
}

export interface VPNPeerProvisionForm {
  id: string
  name: string
  mode: VPNPeerMode
  address: string
  remoteNetworks: string
  accessNetworks: string[]
  internetAccess: boolean
  persistentKeepalive: number
}

export interface VPNPeerProvisionResponse {
  overview: VPNOverview
  client_config: string
  file_name: string
  one_time: boolean
}

export type NetworkTab = 'interfaces' | 'routes' | 'dhcp'

export interface NetworkInterface {
  name: string
  index: number
  kind: string
  status: 'up' | 'down' | 'no-carrier' | string
  admin_up: boolean
  carrier: boolean
  mtu: number
  mac: string
  ipv4: string[]
  ipv6: string[]
  speed_mbps: number
  driver?: string
  duplex?: string
  wireless: boolean
  parent?: string
  vlan_id?: number
  master?: string
  rx_bytes: number
  tx_bytes: number
  rx_packets: number
  tx_packets: number
  rx_errors: number
  tx_errors: number
  route_count: number
  default_ipv4: boolean
  default_ipv6: boolean
}

export interface InterfaceProfile {
  name: string
  role: string
  display_name: string
  link_managed: boolean
  admin_up: boolean
  mtu: number
  address_mode: 'system' | 'static' | string
  ipv4?: string[]
  ipv6?: string[]
}

export interface VLANConfig {
  name: string
  parent: string
  vlan_id: number
  mtu: number
  ipv4?: string[]
  ipv6?: string[]
  admin_up?: boolean
}

export interface ManagedInterfaceConfig {
  name: string
  kind: 'vlan' | 'bridge' | 'dummy'
  parent?: string
  vlan_id?: number
  members: string[]
  mtu: number
  ipv4: string[]
  ipv6: string[]
  admin_up: boolean
  role: string
  display_name: string
}

export interface KernelRoute {
  id: string
  family: 'ipv4' | 'ipv6'
  destination: string
  gateway?: string
  source?: string
  interface: string
  metric: number
  table: number
  protocol: number
  protocol_name: string
  managed: boolean
  active: boolean
  issues: string[]
}

export interface ManagedRoute {
  id: string
  family: 'ipv4' | 'ipv6'
  destination: string
  gateway: string
  interface: string
  metric: number
  enabled: boolean
  description: string
}

export interface ManagedGateway {
  id: string
  name: string
  family: 'ipv4' | 'ipv6'
  address: string
  interface: string
  metric: number
  enabled: boolean
  description: string
  created_at: string
  updated_at: string
}

export interface GatewayStatus extends ManagedGateway {
  state: 'ready' | 'pending' | 'down' | 'disabled' | string
  installed: boolean
  interface_up: boolean
  neighbor_state?: string
  issues: string[]
}

export interface DHCPReservation {
  id: string
  scope_id: string
  hostname: string
  mac: string
  client_id?: string
  ipv4: string
  duid?: string
  ipv6?: string
  device_type?: string
  comment: string
}

export interface DHCPScope {
  id: string
  name: string
  enabled: boolean
  interface: string
  range_start: string
  range_end: string
  netmask: string
  gateway: string
  dns: string[]
  domain: string
  lease_time_minutes: number
  authoritative: boolean
  ipv6_mode: 'off' | 'slaac' | 'stateless' | 'stateful'
  ipv6_range_start?: string
  ipv6_range_end?: string
  ipv6_prefix_length: number
  ipv6_dns: string[]
}

export interface DHCPConfig {
  enabled: boolean
  scopes: DHCPScope[]
  interface: string
  range_start: string
  range_end: string
  netmask: string
  gateway: string
  dns: string[]
  domain: string
  lease_time_minutes: number
  authoritative: boolean
  reservations: DHCPReservation[]
}

export interface NetworkDevice {
  mac: string
  hostname: string
  custom_name: string
  vendor: string
  device_type: string
  interface: string
  ipv4: string
  ipv6: string[]
  source: 'dhcp' | 'reservation' | 'neighbor' | string
  confidence: 'high' | 'medium' | 'low' | string
  first_seen: string
  last_seen: string
  online: boolean
  expires_at?: string
  scope_id?: string
  network_name?: string
  vlan_id?: number
  address_mode?: 'dynamic' | 'reserved' | string
}

export interface DeviceStats {
  total: number
  online: number
  ipv4: number
  ipv6: number
  identified: number
  low_confidence: number
}

export interface NetworkOverview {
  mode: 'host' | 'gateway'
  observed_at: string
  interfaces: NetworkInterface[]
  interface_profiles: Record<string, InterfaceProfile>
  kernel_routes: KernelRoute[]
  managed_routes: ManagedRoute[]
  managed_gateways: ManagedGateway[]
  gateway_status: GatewayStatus[]
  configured_vlans: VLANConfig[]
  configured_links: ManagedInterfaceConfig[]
  dhcp: {
    service_status: string
    config: DHCPConfig
  }
  devices: NetworkDevice[]
  device_stats: DeviceStats
}

export interface InterfaceForm {
  name: string
  displayName: string
  role: string
  adminUp: boolean
  mtu: number
  addressMode: 'system' | 'none' | 'static'
  ipv4: string
  ipv6: string
}

export interface VLANForm {
  name: string
  parent: string
  vlanID: number
  mtu: number
}

export interface ManagedInterfaceForm {
  editing: boolean
  name: string
  kind: 'vlan' | 'bridge' | 'dummy'
  parent: string
  vlanID: number
  members: string[]
  mtu: number
  ipv4: string
  ipv6: string
  adminUp: boolean
  role: string
  displayName: string
}

export interface RouteForm {
  id: string
  family: 'ipv4' | 'ipv6'
  destination: string
  gateway: string
  interface: string
  metric: number
  enabled: boolean
  description: string
}

export interface GatewayForm {
  id: string
  name: string
  family: 'ipv4' | 'ipv6'
  address: string
  interface: string
  metric: number
  enabled: boolean
  description: string
}

export interface DHCPForm {
  id: string
  name: string
  enabled: boolean
  interface: string
  rangeStart: string
  rangeEnd: string
  netmask: string
  gateway: string
  dns: string
  domain: string
  leaseTimeMinutes: number
  authoritative: boolean
  ipv6Mode: 'off' | 'slaac' | 'stateless' | 'stateful'
  ipv6RangeStart: string
  ipv6RangeEnd: string
  ipv6PrefixLength: number
  ipv6DNS: string
}

export interface ReservationForm {
  scopeID: string
  hostname: string
  mac: string
  clientID: string
  ipv4: string
  duid: string
  ipv6: string
  deviceType: string
  comment: string
}

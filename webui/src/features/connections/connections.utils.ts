import type {
  Connection,
  ConnectionBlockKind,
  FirewallRulePayload,
  OperatingMode,
  RawConnection,
  RawFirewallEvent,
} from './types'

export { csvCell } from '@/shared/utils/csv'

function stringValue(value: string | number | undefined): string {
  return value === undefined ? '' : String(value)
}

function normalizedIdentityName(value: string | undefined): string {
  const name = String(value || '').trim()
  const normalized = name.toLowerCase().replace(/\.$/, '')
  if (
    !normalized ||
    normalized.startsWith('_') ||
    normalized === 'localhost' ||
    normalized === 'localhost.localdomain' ||
    normalized.endsWith('.localhost') ||
    isIPAddress(normalized)
  ) {
    return ''
  }
  return name
}

function isIPAddress(value: string): boolean {
  const normalized = value.replace(/^\[|\]$/g, '')
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(normalized)) return true
  return normalized.includes(':') && /^[0-9a-f:.]+$/i.test(normalized)
}

function isHostIdentitySource(source: string | undefined): boolean {
  return [
    'ptr',
    'manual',
    'dhcp',
    'dhcp-reservation',
    'reservation',
    'network-device',
    'hosts',
    'mdns',
    'llmnr',
    'netbios',
  ].includes(String(source || '').trim().toLowerCase())
}

export function normalizeMode(value: string | undefined): OperatingMode {
  return value === 'gateway' ? 'gateway' : 'host'
}

export function normalizeConnection(
  raw: RawConnection,
  fallbackMode: OperatingMode,
): Connection {
  const direction = raw.direction || 'unknown'
  const inbound = direction.includes('inbound')
  const now = new Date().toISOString()
  const first = raw.first_seen || raw.ts || raw.observed_at || now
  const last = raw.last_seen || raw.ts || raw.observed_at || first
  let duration = Number(raw.duration_seconds || 0)
  if (!duration) {
    const difference = new Date(last).getTime() - new Date(first).getTime()
    if (Number.isFinite(difference) && difference > 0) {
      duration = Math.floor(difference / 1000)
    }
  }

  const clientPort = stringValue(
    raw.client_port ?? (inbound ? raw.dst_port : raw.src_port),
  )
  const remotePort = stringValue(
    raw.remote_port ?? (inbound ? raw.src_port : raw.dst_port),
  )
  const legacyName = normalizedIdentityName(raw.dst_host)
  const legacyIsHost = isHostIdentitySource(raw.dns_source)
  const explicitRemoteHost = normalizedIdentityName(raw.remote_host)
  const remoteSourceIsHost = isHostIdentitySource(raw.remote_host_source)
  // Historical responses retain dst_host as a compatibility projection. When
  // the independent remote-host fields are present, dst_host is a host identity
  // projection and must never be promoted back into Domain.
  const dstHostIsIdentity =
    legacyIsHost || Boolean(explicitRemoteHost) || remoteSourceIsHost
  const remoteHost = explicitRemoteHost || (legacyIsHost ? legacyName : '')
  const domain =
    normalizedIdentityName(raw.domain) ||
    (!dstHostIsIdentity ? legacyName : '') ||
    (Array.isArray(raw.dns_aliases)
      ? normalizedIdentityName(
          raw.dns_aliases.find((alias) => String(alias || '').trim()),
        )
      : '')

  return {
    record_type: 'connection',
    id: String(
      raw.id ??
        `${raw.protocol}|${raw.src}|${raw.src_port}|${raw.dst}|${raw.dst_port}`,
    ),
    mode: raw.mode ? normalizeMode(raw.mode) : fallbackMode,
    direction,
    protocol: raw.protocol || '',
    src: raw.src || '',
    dst: raw.dst || '',
    src_port: stringValue(raw.src_port),
    dst_port: stringValue(raw.dst_port),
    reply_src: raw.reply_src || '',
    reply_dst: raw.reply_dst || '',
    reply_src_port: stringValue(raw.reply_src_port),
    reply_dst_port: stringValue(raw.reply_dst_port),
    client_ip: raw.client_ip || (inbound ? raw.dst : raw.src) || '',
    client_port: clientPort,
    remote_ip: raw.remote_ip || (inbound ? raw.src : raw.dst) || '',
    remote_port: remotePort,
    service_port: stringValue(
      raw.service_port ??
        (inbound
          ? raw.client_port || raw.dst_port
          : raw.remote_port || raw.dst_port),
    ),
    state: raw.state || '',
    ttl: Number(raw.ttl || 0),
    bytes_up: Number(raw.bytes_up || 0),
    bytes_dn: Number(raw.bytes_dn || 0),
    packets_up: Number(raw.packets_up || 0),
    packets_dn: Number(raw.packets_dn || 0),
    rate_up_bps: Number(raw.rate_up_bps || 0),
    rate_dn_bps: Number(raw.rate_dn_bps || 0),
    nat: Boolean(raw.nat),
    dns_flow: Boolean(raw.dns_flow),
    domain,
    dns_aliases: Array.isArray(raw.dns_aliases) ? raw.dns_aliases : [],
    dns_query_type: raw.dns_query_type || '',
    dns_source: legacyIsHost && !raw.domain ? '' : raw.dns_source || '',
    dns_confidence: legacyIsHost && !raw.domain ? '' : raw.dns_confidence || '',
    dns_observed_at: raw.dns_observed_at || '',
    remote_host: remoteHost,
    remote_host_source:
      raw.remote_host_source ||
      (legacyIsHost && remoteHost ? raw.dns_source || '' : ''),
    remote_host_confidence:
      raw.remote_host_confidence ||
      (legacyIsHost && remoteHost ? raw.dns_confidence || '' : ''),
    remote_host_observed_at: raw.remote_host_observed_at || '',
    service: raw.service || '',
    policy_status: raw.policy_status || '',
    policy_source: raw.policy_source || '',
    policy_name: raw.policy_name || '',
    policy_action: raw.policy_action || '',
    first_seen: first,
    last_seen: last,
    duration_seconds: duration,
    process_pid: Number(raw.process_pid || 0),
    process_uid: Number(raw.process_uid || 0),
    process_name: raw.process_name || '',
    process_user: raw.process_user || '',
    local_host: raw.local_host || '',
    event_kind: '',
    event_label: '',
    event_action: '',
    event_reason: '',
    event_rule_id: '',
    event_rule_name: '',
    event_chain: '',
    event_input_interface: '',
    event_output_interface: '',
    event_count: 0,
    event_bytes: 0,
    event_tcp_flags: '',
    event_icmp_type: -1,
    event_icmp_code: -1,
  }
}

export function normalizeFirewallEvent(
  raw: RawFirewallEvent,
  fallbackMode: OperatingMode,
): Connection {
  const firstSeen = raw.first_seen || raw.last_seen || new Date().toISOString()
  const lastSeen = raw.last_seen || firstSeen
  const action = String(raw.action || 'drop').toLowerCase()
  const bytes = Math.max(0, Number(raw.bytes || 0))
  const count = Math.max(1, Number(raw.count || 1))
  const connection = normalizeConnection(
    {
      id: `firewall:${raw.id || `${raw.sequence || 0}:${firstSeen}`}`,
      mode: raw.mode,
      direction: raw.direction,
      protocol: raw.protocol,
      src: raw.src,
      dst: raw.dst,
      src_port: raw.src_port,
      dst_port: raw.dst_port,
      client_ip: raw.client_ip,
      client_port: raw.client_port,
      remote_ip: raw.remote_ip,
      remote_port: raw.remote_port,
      service_port: raw.service_port,
      state: action.toUpperCase(),
      bytes_up: raw.direction?.includes('inbound') ? 0 : bytes,
      bytes_dn: raw.direction?.includes('inbound') ? bytes : 0,
      packets_up: raw.direction?.includes('inbound') ? 0 : count,
      packets_dn: raw.direction?.includes('inbound') ? count : 0,
      service: raw.label || 'Evento do firewall',
      policy_status: 'blocked',
      policy_source: 'nftables',
      policy_name: raw.rule_name || raw.rule_id || 'Política nftables',
      policy_action: action,
      first_seen: firstSeen,
      last_seen: lastSeen,
    },
    fallbackMode,
  )
  return {
    ...connection,
    record_type: 'firewall_event',
    event_kind: raw.kind || 'policy-drop',
    event_label: raw.label || 'Pacote bloqueado pelo firewall',
    event_action: action,
    event_reason: raw.reason || 'policy',
    event_rule_id: raw.rule_id || '',
    event_rule_name: raw.rule_name || '',
    event_chain: raw.chain || '',
    event_input_interface: raw.input_interface || '',
    event_output_interface: raw.output_interface || '',
    event_count: count,
    event_bytes: bytes,
    event_tcp_flags: raw.tcp_flags || '',
    event_icmp_type: Number(raw.icmp_type ?? -1),
    event_icmp_code: Number(raw.icmp_code ?? -1),
  }
}

export function isLoopbackAddress(value: string): boolean {
  const address = value
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
  return (
    address === '::1' ||
    address === '0:0:0:0:0:0:0:1' ||
    /^127(?:\.\d{1,3}){3}$/.test(address) ||
    /^::ffff:127\./.test(address)
  )
}

export function isLocalMachineConnection(connection: Connection): boolean {
  const direction = connection.direction.toLowerCase()
  const domain = connection.domain
    .trim()
    .toLowerCase()
    .replace(/\.$/, '')
  const endpoints = [
    connection.client_ip,
    connection.remote_ip,
    connection.src,
    connection.dst,
    connection.reply_src,
    connection.reply_dst,
  ]
  return (
    direction === 'local' ||
    domain === 'localhost' ||
    domain.endsWith('.localhost') ||
    endpoints.some(isLoopbackAddress)
  )
}

export function directionPresentation(
  direction: string,
): [symbol: string, label: string] {
  const map: Record<string, [string, string]> = {
    outbound: ['↑', 'Saída'],
    inbound: ['↓', 'Entrada'],
    lateral: ['↔', 'Lateral'],
    local: ['●', 'Local'],
    'local-outbound': ['↑', 'Firewall → rede'],
    'local-inbound': ['↓', 'Rede → firewall'],
    transit: ['⇄', 'Trânsito'],
    unknown: ['?', 'Indefinida'],
  }
  return map[direction] || ['?', 'Indefinida']
}

export function stateClass(connection: Connection): string {
  if (connection.protocol.toLowerCase() !== 'tcp' || !connection.state) {
    return ''
  }
  const classes: Record<string, string> = {
    ESTABLISHED: 'state-established',
    SYN_SENT: 'state-syn_sent',
    SYN_RECV: 'state-syn_sent',
    TIME_WAIT: 'state-time_wait',
    FIN_WAIT: 'state-time_wait',
    CLOSE_WAIT: 'state-close_wait',
    LAST_ACK: 'state-close_wait',
    CLOSE: 'state-close_wait',
  }
  return classes[connection.state.toUpperCase()] || ''
}

export function dnsSourceLabel(connection: Connection): string {
  if (connection.dns_source === 'dnstap') return 'dnstap por cliente'
  if (connection.dns_source === 'ptr') return 'PTR'
  if (connection.dns_source === 'unbound-cache') return 'Cache Unbound'
  return connection.dns_source || 'DNS'
}

export function hostSourceLabel(connection: Connection): string {
  const source = connection.remote_host_source.toLowerCase()
  if (source === 'manual') return 'Nome manual'
  if (source === 'dhcp-reservation' || source === 'reservation') {
    return 'Reserva DHCP'
  }
  if (source === 'dhcp') return 'Lease DHCP'
  if (source === 'network-device') return 'Inventário de rede'
  if (source === 'hosts') return '/etc/hosts'
  if (source === 'mdns') return 'mDNS'
  if (source === 'llmnr') return 'LLMNR'
  if (source === 'netbios') return 'NetBIOS'
  if (source === 'ptr') return 'PTR reverso'
  return connection.remote_host_source || 'Identidade não informada'
}

export function policyTooltip(connection: Connection): string {
  const source =
    connection.policy_source === 'dns' ? 'DNS/RPZ' : 'Firewall'
  const detail = [source, connection.policy_name].filter(Boolean).join(' · ')
  return `A conexão corresponde a uma política de bloqueio atualmente configurada: ${detail}`
}

export function formatDuration(value: number): string {
  const seconds = Math.max(0, Number(value || 0))
  if (seconds < 60) return `${Math.floor(seconds)}s`
  if (seconds < 3600) {
    return `${Math.floor(seconds / 60)}m ${Math.floor(seconds % 60)}s`
  }
  if (seconds < 86400) {
    return `${Math.floor(seconds / 3600)}h ${Math.floor(
      (seconds % 3600) / 60,
    )}m`
  }
  return `${Math.floor(seconds / 86400)}d ${Math.floor(
    (seconds % 86400) / 3600,
  )}h`
}

export function formatDateTime(value: string): string {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return '—'
  return date.toLocaleString('pt-BR', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  })
}

export function formatBytes(value: number): string {
  const bytes = Number(value || 0)
  if (!bytes || bytes < 1) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  const index = Math.min(
    units.length - 1,
    Math.floor(Math.log(bytes) / Math.log(1024)),
  )
  return `${(bytes / Math.pow(1024, index)).toFixed(
    index === 0 ? 0 : 1,
  )} ${units[index]}`
}

export function formatRate(value: number): string {
  return `${formatBytes(value)}/s`
}

export function toLocalDateTimeInput(date: Date): string {
  const offset = date.getTimezoneOffset() * 60_000
  return new Date(date.getTime() - offset).toISOString().slice(0, 19)
}

export function quickBlockRule(
  connection: Connection,
  kind: Exclude<ConnectionBlockKind, 'dns'>,
  mode: OperatingMode,
): FirewallRulePayload {
  const inbound = connection.direction.includes('inbound')
  let chain = 'output'
  let source = 'any'
  let destination = connection.remote_ip
  let destinationPort = ''
  let protocol = 'any'

  if (
    mode === 'gateway' &&
    !connection.direction.startsWith('local-')
  ) {
    chain = 'forward'
    if (kind === 'ip') {
      source = inbound ? connection.remote_ip : 'any'
      destination = inbound ? 'any' : connection.remote_ip
    } else {
      source = inbound
        ? connection.remote_ip
        : connection.client_ip || 'any'
      destination = inbound
        ? connection.client_ip || 'any'
        : connection.remote_ip
    }
  } else if (inbound) {
    chain = 'input'
    source = connection.remote_ip
    destination = 'any'
  }

  if (kind === 'flow') {
    const observedProtocol = connection.protocol.toLowerCase()
    protocol = ['icmp', 'icmpv6'].includes(observedProtocol)
      ? 'icmp'
      : ['tcp', 'udp'].includes(observedProtocol)
        ? observedProtocol
      : 'any'
    if (protocol === 'tcp' || protocol === 'udp') {
      destinationPort = inbound
        ? connection.service_port ||
          connection.client_port ||
          connection.dst_port
        : connection.remote_port || connection.dst_port
    }
  }

  return {
    priority: -1000,
    name:
      kind === 'ip'
        ? `Bloquear IP ${connection.remote_ip}`
        : `Bloquear fluxo ${connection.remote_ip}`,
    description: `Bloqueio rápido criado pela tela de Conexões (${connection.direction || 'indefinida'}).`,
    chain,
    family: connection.remote_ip.includes(':') ? 'ipv6' : 'ipv4',
    protocol,
    src_addr: source || 'any',
    dst_addr: destination || 'any',
    src_port: '',
    dst_port: destinationPort,
    action: 'drop',
    enabled: true,
  }
}

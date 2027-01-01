import type { AuditEvent } from './types'

export interface AuditPresentationDetail {
  key: string
  value: string
}

export interface AuditEventPresentation {
  title: string
  meta: string[]
  details: AuditPresentationDetail[]
  rawMessage?: string
  hasDetails: boolean
}

const requestTitles: Record<string, string> = {
  'GET /api/connections': 'Lista de conexões atualizada',
  'GET /api/connections/history': 'Histórico de conexões consultado',
  'GET /api/connections/timeline': 'Gráficos de conexões atualizados',
  'GET /api/network/overview': 'Estado da rede consultado',
  'GET /api/audit/overview': 'Visão geral da Auditoria atualizada',
  'GET /api/ids/alerts': 'Alertas do IDS/IPS consultados',
  'GET /api/ids/overview': 'Estado do IDS/IPS consultado',
  'POST /api/ids/sources/update': 'Atualização das assinaturas do IDS/IPS solicitada',
  'GET /api/settings/system': 'Informações do sistema consultadas',
  'GET /api/system/services': 'Estado dos serviços consultado',
  'GET /api/settings/backup': 'Estado dos backups consultado',
  'GET /api/settings/users': 'Usuários do SECENTRAL consultados',
  'GET /api/settings/kernel': 'Parâmetros do kernel consultados',
  'GET /api/settings/general': 'Configurações gerais consultadas',
  'GET /api/settings/components': 'Componentes do sistema consultados',
  'GET /api/settings/session': 'Dados da sessão consultados',
  'GET /api/dns/stats': 'Métricas do DNS consultadas',
  'GET /api/dns/events': 'Eventos do DNS consultados',
  'GET /api/dns/status': 'Estado do DNS consultado',
  'GET /api/dns/overrides': 'Exceções DNS consultadas',
  'GET /api/dns/upstream': 'Resolvedor DNS upstream consultado',
  'GET /api/blocklists': 'Listas de bloqueio DNS consultadas',
  'GET /api/firewall/rules': 'Regras de firewall consultadas',
  'GET /api/firewall/status': 'Estado do firewall consultado',
  'GET /api/nat/rules': 'Regras de NAT consultadas',
  'GET /api/system/updates': 'Atualizações do sistema consultadas',
}

const actionLabels: Record<string, string> = {
  'auth.login.success': 'Autenticação · acesso aceito',
  'auth.login.rejected': 'Autenticação · acesso rejeitado',
  'auth.session.refresh': 'Autenticação · sessão renovada',
  'auth.session.refresh.rejected': 'Autenticação · renovação rejeitada',
  'auth.logout': 'Autenticação · sessão encerrada',
  'firewall.rule.create': 'Firewall · regra criada',
  'firewall.rule.update': 'Firewall · regra atualizada',
  'firewall.rule.state': 'Firewall · estado da regra alterado',
  'firewall.rule.delete': 'Firewall · regra removida',
  'firewall.policy.apply': 'Firewall · política reaplicada',
  'nat.rule.create': 'NAT · regra criada',
  'nat.rule.state': 'NAT · estado da regra alterado',
  'nat.rule.delete': 'NAT · regra removida',
  'dns.upstream.update': 'DNS · upstream alterado',
  'dns.override.create': 'DNS · exceção criada',
  'dns.override.delete': 'DNS · exceção removida',
  'dns.blocklist.create': 'DNS · lista criada',
  'dns.blocklist.state': 'DNS · estado da lista alterado',
  'dns.blocklist.delete': 'DNS · lista removida',
  'dns.blocklists.update': 'DNS · listas atualizadas',
  'dns.blocklist.update': 'DNS · lista atualizada',
  'ids.config.update': 'IDS/IPS · configuração alterada',
  'ids.sources.update': 'IDS/IPS · fontes alteradas',
  'ids.rules.update': 'IDS/IPS · assinaturas atualizadas',
  'network.interface.create': 'Rede · interface criada',
  'network.interface.update': 'Rede · interface atualizada',
  'network.interface.delete': 'Rede · interface removida',
  'network.vlan.create': 'Rede · VLAN criada',
  'network.vlan.delete': 'Rede · VLAN removida',
  'network.route.create': 'Rede · rota criada',
  'network.route.update': 'Rede · rota atualizada',
  'network.route.delete': 'Rede · rota removida',
  'network.gateway.create': 'Rede · gateway criado',
  'network.gateway.update': 'Rede · gateway atualizado',
  'network.gateway.delete': 'Rede · gateway removido',
  'network.dhcp.update': 'Rede · DHCP alterado',
  'network.reservation.create': 'Rede · reserva DHCP criada',
  'network.reservation.delete': 'Rede · reserva DHCP removida',
  'network.device.update': 'Rede · dispositivo atualizado',
  'network.device.forget': 'Rede · dispositivo esquecido',
  'service.start': 'Serviço · inicialização',
  'service.stop': 'Serviço · interrupção',
  'service.restart': 'Serviço · reinicialização',
  'user.create': 'Usuário · criação',
  'user.update': 'Usuário · atualização',
  'user.status': 'Usuário · estado alterado',
  'user.delete': 'Usuário · remoção',
  'user.password.reset': 'Usuário · senha redefinida',
  'backup.export': 'Backup · exportação',
  'backup.import': 'Backup · restauração',
  'maintenance.run': 'Sistema · manutenção',
  'settings.general.update': 'Configuração · dados gerais alterados',
  'system.updates.check': 'Sistema · atualizações consultadas',
}

const detailLabels: Record<string, string> = {
  action: 'Ação',
  after: 'Estado posterior',
  before: 'Estado anterior',
  count: 'Quantidade',
  duration_ms: 'Duração',
  enabled: 'Ativo',
  level: 'Nível original',
  method: 'Método HTTP',
  mode: 'Modo',
  msg: 'Tipo do registro',
  nfqueue: 'NFQUEUE',
  ok: 'Concluída',
  path: 'Rota',
  remote: 'Origem da requisição',
  req_id: 'Correlação',
  running: 'Em execução',
  service: 'Serviço',
  status: 'Status HTTP',
  time: 'Horário original',
}

const serviceNames: Record<string, string> = {
  'secentral-manager.service': 'SECENTRAL Manager',
  'secentral-netdaemon.service': 'Net-Daemon',
  'nftables.service': 'nftables',
  'suricata.service': 'Suricata',
  'unbound.service': 'Unbound DNS',
  'secentral-dhcp.service': 'DHCP Server',
}

function plainRecord(value: unknown): Record<string, unknown> | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined
  return value as Record<string, unknown>
}

function parseStructuredMessage(message: string): Record<string, unknown> | undefined {
  const trimmed = message.trim()
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) return undefined
  try {
    return plainRecord(JSON.parse(trimmed))
  } catch {
    return undefined
  }
}

function stringValue(value: unknown): string {
  return typeof value === 'string' ? value.trim() : ''
}

function numberValue(value: unknown): number | undefined {
  const numeric = Number(value)
  return Number.isFinite(numeric) ? numeric : undefined
}

function statusLabel(status: number | undefined): string {
  if (status === undefined) return ''
  const labels: Record<number, string> = {
    200: 'OK', 201: 'Criado', 202: 'Aceito', 204: 'Sem conteúdo',
    400: 'Requisição inválida', 401: 'Não autenticado', 403: 'Negado',
    404: 'Não encontrado', 409: 'Conflito', 422: 'Dados inválidos',
    429: 'Limite excedido', 500: 'Erro interno', 502: 'Gateway inválido',
    503: 'Indisponível',
  }
  return `${status} ${labels[status] ?? (status < 400 ? 'Concluído' : 'Falha')}`
}

function clientAddress(remote: string): string {
  if (!remote) return ''
  if (remote.startsWith('[')) return remote.slice(1, remote.indexOf(']') > 0 ? remote.indexOf(']') : undefined)
  return remote.includes(':') && remote.indexOf(':') === remote.lastIndexOf(':')
    ? remote.slice(0, remote.lastIndexOf(':'))
    : remote
}

function serviceLabel(unit: string): string {
  return serviceNames[unit] ?? unit.replace(/\.service$/i, '')
}

function humanizePlainMessage(message: string): string {
  let match = message.match(/^Started\s+([^\s]+)(?:\s+-\s+.*)?\.?$/i)
  if (match) return `Serviço ${serviceLabel(match[1])} iniciado`
  match = message.match(/^Stopped\s+([^\s]+)(?:\s+-\s+.*)?\.?$/i)
  if (match) return `Serviço ${serviceLabel(match[1])} interrompido`
  match = message.match(/^Stopping\s+([^\s]+)(?:\s+-\s+.*)?\.\.\.$/i)
  if (match) return `Interrompendo o serviço ${serviceLabel(match[1])}`
  match = message.match(/^([^:]+):\s+Deactivated successfully\.?$/i)
  if (match) return `Serviço ${serviceLabel(match[1])} desativado com sucesso`
  return message
}

function structuredTitle(data: Record<string, unknown>): string {
  const message = stringValue(data.msg)
  const method = stringValue(data.method).toUpperCase()
  const path = stringValue(data.path)
  const status = numberValue(data.status)
  if (message === 'request') {
    const route = `${method} ${path}`.trim()
    const title = requestTitles[route]
      ?? (path.startsWith('/app/assets/') ? 'Recurso da interface carregado' : 'Requisição processada pelo Manager')
    return status !== undefined && status >= 400 ? `Falha: ${title}` : title
  }

  const action = stringValue(data.action)
  const service = stringValue(data.service)
  const count = numberValue(data.count)
  switch (message) {
    case 'privileged IPC action':
      return action === 'update_suricata_rules'
        ? 'Atualização privilegiada das assinaturas enviada ao Net-Daemon'
        : `Ação privilegiada enviada ao Net-Daemon${action ? `: ${action}` : ''}`
    case 'Suricata desired state applied':
      return 'Estado desejado da Suricata aplicado'
    case 'rules applied successfully directly to base chains':
      return count === undefined
        ? 'Regras aplicadas diretamente às cadeias base do nftables'
        : `${count.toLocaleString('pt-BR')} regras aplicadas às cadeias base do nftables`
    case 'systemd: reloading unit definitions':
      return 'systemd recarregou as definições de unidades'
    case 'systemd: disabling service':
      return `Serviço ${serviceLabel(service || 'desconhecido')} desabilitado pelo systemd`
    default:
      return humanizePlainMessage(message || 'Evento estruturado do serviço')
  }
}

function formatDetail(key: string, value: unknown): string {
  if (key === 'duration_ms') {
    const duration = numberValue(value)
    return duration === undefined ? String(value ?? '—') : `${duration.toLocaleString('pt-BR')} ms`
  }
  if (key === 'status') return statusLabel(numberValue(value)) || String(value ?? '—')
  if (key === 'remote') return clientAddress(stringValue(value)) || '—'
  if (key === 'service') return serviceLabel(stringValue(value)) || '—'
  if (typeof value === 'boolean') return value ? 'Sim' : 'Não'
  if (typeof value === 'number') return value.toLocaleString('pt-BR')
  if (value && typeof value === 'object') return JSON.stringify(value, null, 2)
  return String(value ?? '—')
}

function structuredMeta(data: Record<string, unknown>): string[] {
  const message = stringValue(data.msg)
  if (message === 'request') {
    const method = stringValue(data.method).toUpperCase()
    const path = stringValue(data.path)
    const status = statusLabel(numberValue(data.status))
    const duration = numberValue(data.duration_ms)
    const remote = clientAddress(stringValue(data.remote))
    return [
      `${method} ${path}`.trim(),
      status,
      duration === undefined ? '' : `${duration.toLocaleString('pt-BR')} ms`,
      remote ? `IP ${remote}` : '',
    ].filter(Boolean)
  }

  return [
    stringValue(data.action) ? actionLabels[stringValue(data.action)] ?? stringValue(data.action) : '',
    stringValue(data.mode) ? `Modo ${stringValue(data.mode).toUpperCase()}` : '',
    typeof data.running === 'boolean' ? (data.running ? 'Em execução' : 'Parada') : '',
    typeof data.ok === 'boolean' ? (data.ok ? 'Concluída' : 'Falhou') : '',
  ].filter(Boolean)
}

function detailEntries(record: Record<string, unknown>): AuditPresentationDetail[] {
  return Object.entries(record).map(([key, value]) => ({
    key: detailLabels[key] ?? key.replaceAll('_', ' '),
    value: formatDetail(key, value),
  }))
}

export function auditActionLabel(action?: string): string {
  if (!action) return ''
  return actionLabels[action] ?? action.split('.').join(' · ')
}

export function auditEventPresentation(event: AuditEvent): AuditEventPresentation {
  const structured = parseStructuredMessage(event.message)
  const title = structured ? structuredTitle(structured) : humanizePlainMessage(event.message)
  const meta = structured
    ? structuredMeta(structured)
    : [
        auditActionLabel(event.action),
        event.outcome
          ? `Resultado: ${{ success: 'sucesso', denied: 'negado', failure: 'falha' }[event.outcome]}`
          : '',
      ].filter(Boolean)
  const structuredDetails = structured ? detailEntries(structured) : []
  const eventDetails = detailEntries(event.details ?? {})
  const details = [...structuredDetails, ...eventDetails]
  const rawMessage = structured || title !== event.message ? event.message : undefined
  const hasDetails = Boolean(
    event.actor || event.clientIp || event.targetId || event.requestId || event.integrity ||
    event.pid || event.unit || details.length || rawMessage,
  )
  return { title, meta, details, rawMessage, hasDetails }
}

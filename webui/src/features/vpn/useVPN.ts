import { computed, onBeforeUnmount, onMounted, reactive, ref } from 'vue'

import { fetchNetworkOverview } from '@/features/network/network.api'
import { fetchCurrentSession } from '@/features/settings/settings.api'
import { controlVPN, fetchVPNOverview, provisionVPNPeer, saveVPNConfig } from './vpn.api'
import type {
  VPNAccessNetworkOption,
  VPNControlAction,
  VPNOverview,
  VPNPeerMode,
  VPNPeerProvisionResponse,
  VPNTab,
  WireGuardConfigPayload,
  WireGuardForm,
  WireGuardPeerForm,
} from './types'

const emptyOverview = (): VPNOverview => ({
  backend: 'wireguard', operating_mode: 'host', installed: false, configured: false, enabled: false,
  active: false, service_status: 'unknown', interface_name: 'secentral-wg0', addresses: [],
  peers: [], routes: [], default_route_guard: true, observed_at: '', issues: [],
  receive_errors: 0, transmit_errors: 0, firewall_ready: false,
  forwarding_ready: false, remote_access_ready: false,
})

function splitList(value: string): string[] {
  return [...new Set(value.split(/[\n,]/).map((item) => item.trim()).filter(Boolean))]
}

function normalizeAccessNetworkList(value: string): string[] {
  return [...new Set(splitList(value).map((item) => canonicalIPv4Network(item) || item))]
}

function peerForm(peer?: VPNOverview['peers'][number]): WireGuardPeerForm {
  return {
    id: peer?.id || crypto.randomUUID(),
    name: peer?.name || '',
    mode: peer?.mode || 'remote_access',
    publicKey: peer?.public_key || '',
    endpoint: peer?.endpoint || '',
    allowedIPs: peer?.allowed_ips.join(', ') || '',
    accessNetworks: peer?.access_networks.join(', ') || '',
    internetAccess: peer?.internet_access || false,
    persistentKeepalive: peer?.persistent_keepalive || 0,
  }
}

export function useVPN() {
  const overview = ref<VPNOverview>(emptyOverview())
  const activeTab = ref<VPNTab>('overview')
  const loading = ref(false)
  const loaded = ref(false)
  const busy = ref<'' | VPNControlAction | 'save' | 'provision'>('')
  const error = ref('')
  const notice = ref('')
  const canAdmin = ref(false)
  const form = reactive<WireGuardForm>({
    addresses: '', publicEndpoint: '', listenPort: 51820, mtu: 1420, dns: '', enabled: false, peers: [],
  })
  const accessNetworkOptions = ref<VPNAccessNetworkOption[]>([])
  const provisionOpen = ref(false)
  const generatedProfile = ref<VPNPeerProvisionResponse | null>(null)
  const provisionForm = reactive({
    id: '', name: '', mode: 'remote_access' as VPNPeerMode, address: '', remoteNetworks: '', accessNetworks: [] as string[],
    internetAccess: false, persistentKeepalive: 25,
  })
  let refreshTimer: number | undefined
  let generatedProfileTimer: number | undefined
  let noticeTimer: number | undefined

  function showNotice(message: string) {
    notice.value = message
    if (noticeTimer) window.clearTimeout(noticeTimer)
    noticeTimer = window.setTimeout(() => { notice.value = '' }, 8_000)
  }

  const connectedPeers = computed(() => overview.value.peers.filter((peer) => peer.connected).length)
  const receiveBytes = computed(() => overview.value.peers.reduce((sum, peer) => sum + peer.receive_bytes, 0))
  const transmitBytes = computed(() => overview.value.peers.reduce((sum, peer) => sum + peer.transmit_bytes, 0))
  const hasTraffic = computed(() => receiveBytes.value + transmitBytes.value > 0)
  const serverTestAddress = computed(() => overview.value.addresses.find((value) => value.includes('.'))?.split('/')[0] || '')
  const serviceLabel = computed(() => {
    if (!overview.value.installed) return 'Não instalado'
    if (overview.value.active) return 'Túnel ativo'
    if (overview.value.service_status === 'failed') return 'Falha operacional'
    return overview.value.configured ? 'Túnel parado' : 'Não configurado'
  })

  function hydrateForm(value: VPNOverview) {
    form.addresses = value.addresses.join(', ')
    form.publicEndpoint = value.public_endpoint || ''
    form.listenPort = value.listen_port || 51820
    form.mtu = value.mtu || 1420
    form.dns = (value.dns || []).join(', ')
    form.enabled = value.enabled
    form.peers.splice(0, form.peers.length, ...value.peers.map((peer) => peerForm(peer)))
  }

  async function load(force = false) {
    if (loading.value || (loaded.value && !force)) return
    loading.value = true
    error.value = ''
    try {
      const [value, network] = await Promise.all([
        fetchVPNOverview(),
        fetchNetworkOverview().catch(() => null),
      ])
      overview.value = value
      if (network) accessNetworkOptions.value = deriveAccessNetworkOptions(network)
      if (!loaded.value || force) hydrateForm(value)
      loaded.value = true
    } catch (cause) {
      error.value = cause instanceof Error ? cause.message : 'Não foi possível ler a VPN.'
    } finally {
      loading.value = false
    }
  }

  function payload(): WireGuardConfigPayload {
    return {
      backend: 'wireguard',
      interface_name: 'secentral-wg0',
      addresses: splitList(form.addresses),
      public_endpoint: form.publicEndpoint.trim(),
      listen_port: Number(form.listenPort) || 0,
      mtu: Number(form.mtu) || 0,
      dns: splitList(form.dns),
      enabled: form.enabled,
      peers: form.peers.map((peer) => ({
        id: peer.id,
        name: peer.name.trim(),
        mode: peer.mode,
        public_key: peer.publicKey.trim(),
        endpoint: peer.endpoint.trim() || undefined,
        allowed_ips: splitList(peer.allowedIPs),
        // The editor accepts an interface address such as 192.168.10.1/24 for
        // convenience, but the routing/firewall contract owns canonical
        // networks. Mask it before crossing the API boundary.
        access_networks: normalizeAccessNetworkList(peer.accessNetworks),
        internet_access: peer.internetAccess,
        persistent_keepalive: Number(peer.persistentKeepalive) || 0,
      })),
    }
  }

  async function save() {
    if (!canAdmin.value || busy.value) return
    busy.value = 'save'
    error.value = ''
    notice.value = ''
    try {
      overview.value = await saveVPNConfig(payload())
      hydrateForm(overview.value)
      showNotice(overview.value.active
        ? 'Configuração aplicada e túnel verificado.'
        : 'Configuração salva com o túnel desativado.')
      activeTab.value = 'overview'
    } catch (cause) {
      error.value = cause instanceof Error ? cause.message : 'Falha ao aplicar a VPN.'
    } finally {
      busy.value = ''
    }
  }

  async function control(action: VPNControlAction) {
    if (!canAdmin.value || busy.value) return
    busy.value = action
    error.value = ''
    notice.value = ''
    try {
      overview.value = await controlVPN(action)
      hydrateForm(overview.value)
      showNotice(({
        enable: 'VPN ativada e configurada para retornar após reinicialização.',
        disable: 'VPN desativada e removida da inicialização automática.',
        start: 'Túnel iniciado e verificado.', stop: 'Túnel interrompido.',
        restart: 'Túnel reiniciado e verificado.',
      } as const)[action])
    } catch (cause) {
      error.value = cause instanceof Error ? cause.message : 'Falha ao controlar a VPN.'
    } finally {
      busy.value = ''
    }
  }

  function addPeer() {
    form.peers.push(peerForm())
    activeTab.value = 'peers'
  }

  function openProvision() {
    provisionForm.id = `cliente-${Date.now().toString(36)}`
    provisionForm.name = ''
    provisionForm.mode = 'remote_access'
    provisionForm.address = suggestVPNClientAddress(form.addresses, form.peers.map((peer) => peer.allowedIPs))
    provisionForm.remoteNetworks = ''
    provisionForm.accessNetworks.splice(0)
    provisionForm.internetAccess = false
    provisionForm.persistentKeepalive = 25
    provisionOpen.value = true
  }

  function toggleProvisionNetwork(network: string) {
    const index = provisionForm.accessNetworks.indexOf(network)
    if (index >= 0) provisionForm.accessNetworks.splice(index, 1)
    else provisionForm.accessNetworks.push(network)
  }

  async function provision() {
    if (!canAdmin.value || busy.value) return
    if (!provisionForm.name.trim() || !provisionForm.address.trim()) {
      error.value = 'Informe o nome e o endereço do par.'
      return
    }
    if (provisionForm.mode === 'site_to_site' && (!splitList(provisionForm.remoteNetworks).length || !provisionForm.accessNetworks.length)) {
      error.value = 'Uma ligação entre filiais precisa das redes remotas da filial e de ao menos uma rede local do SECENTRAL.'
      return
    }
    busy.value = 'provision'
    error.value = ''
    notice.value = ''
    try {
      const result = await provisionVPNPeer(provisionForm)
      overview.value = result.overview
      hydrateForm(result.overview)
      generatedProfile.value = result
      if (generatedProfileTimer) window.clearTimeout(generatedProfileTimer)
      generatedProfileTimer = window.setTimeout(closeGeneratedProfile, 5 * 60_000)
      provisionOpen.value = false
      showNotice('Par criado. Baixe agora o perfil: a chave privada não será mostrada novamente.')
    } catch (cause) {
      error.value = cause instanceof Error ? cause.message : 'Falha ao criar o par VPN.'
    } finally {
      busy.value = ''
    }
  }

  function closeGeneratedProfile() {
    generatedProfile.value = null
    if (generatedProfileTimer) window.clearTimeout(generatedProfileTimer)
    generatedProfileTimer = undefined
  }

  async function copyGeneratedProfile() {
    if (!generatedProfile.value) return
    try {
      await navigator.clipboard.writeText(generatedProfile.value.client_config)
      notice.value = 'Perfil do cliente copiado. Guarde-o em local seguro.'
    } catch {
      error.value = 'O navegador não permitiu copiar o perfil.'
    }
  }

  function downloadGeneratedProfile() {
    if (!generatedProfile.value) return
    const blob = new Blob([generatedProfile.value.client_config], { type: 'text/plain;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = generatedProfile.value.file_name
    anchor.click()
    URL.revokeObjectURL(url)
  }

  async function runGuidedTest() {
    activeTab.value = 'test'
    await load(true)
  }

  const testChecks = computed(() => [
    { label: 'Configuração aplicada', ok: overview.value.configured, detail: overview.value.configured ? 'Identidade local protegida.' : 'Salve a configuração base.' },
    { label: 'Endpoint público', ok: Boolean(overview.value.public_endpoint), detail: overview.value.public_endpoint || 'Informe domínio/IP e porta.' },
    { label: 'Túnel ativo', ok: overview.value.active, detail: serviceLabel.value },
    { label: 'Firewall da VPN', ok: overview.value.firewall_ready, detail: overview.value.firewall_ready ? `UDP ${overview.value.listen_port} em ${overview.value.ingress_interface}` : 'Política ainda não confirmada.' },
    { label: 'Roteamento Gateway', ok: overview.value.forwarding_ready, detail: overview.value.forwarding_ready ? 'Encaminhamento IPv4 ativo.' : 'Exige modo Gateway com forwarding.' },
    { label: 'Handshake remoto', ok: connectedPeers.value > 0, detail: connectedPeers.value > 0 ? `${connectedPeers.value} par(es) recente(s).` : 'Conecte um par para confirmar.' },
    { label: 'Tráfego criptografado', ok: hasTraffic.value, detail: hasTraffic.value ? `${formatVPNBytes(receiveBytes.value)} recebidos e ${formatVPNBytes(transmitBytes.value)} enviados.` : 'Execute o ping guiado após conectar.' },
  ])

  function removePeer(index: number) {
    form.peers.splice(index, 1)
  }

  async function copyPublicKey() {
    if (!overview.value.public_key) return
    try {
      await navigator.clipboard.writeText(overview.value.public_key)
      notice.value = 'Chave pública copiada.'
    } catch {
      error.value = 'O navegador não permitiu copiar a chave pública.'
    }
  }

  onMounted(() => {
    void fetchCurrentSession().then((session) => { canAdmin.value = session.role === 'admin' })
    void load()
    refreshTimer = window.setInterval(() => {
      if (!busy.value && activeTab.value === 'overview') void load(true)
    }, 15_000)
  })
  onBeforeUnmount(() => {
    if (refreshTimer) window.clearInterval(refreshTimer)
    if (generatedProfileTimer) window.clearTimeout(generatedProfileTimer)
    if (noticeTimer) window.clearTimeout(noticeTimer)
    generatedProfile.value = null
  })

  return {
    overview, activeTab, loading, loaded, busy, error, notice, canAdmin, form,
    accessNetworkOptions, provisionOpen, provisionForm, generatedProfile,
    connectedPeers, receiveBytes, transmitBytes, serviceLabel, hasTraffic, serverTestAddress, testChecks,
    load, save, control, addPeer, removePeer, copyPublicKey, openProvision,
    toggleProvisionNetwork, provision, closeGeneratedProfile, copyGeneratedProfile,
    downloadGeneratedProfile, runGuidedTest,
  }
}

export function canonicalIPv4Network(cidr: string): string {
  const [address, bitsText] = cidr.split('/')
  const octets = address?.split('.').map(Number) || []
  const bits = Number(bitsText)
  if (octets.length !== 4 || octets.some((part) => !Number.isInteger(part) || part < 0 || part > 255) || !Number.isInteger(bits) || bits < 1 || bits > 32) return ''
  const value = (((octets[0]! << 24) >>> 0) + (octets[1]! << 16) + (octets[2]! << 8) + octets[3]!) >>> 0
  const mask = bits === 32 ? 0xffffffff : (0xffffffff << (32 - bits)) >>> 0
  const network = (value & mask) >>> 0
  return `${[(network >>> 24) & 255, (network >>> 16) & 255, (network >>> 8) & 255, network & 255].join('.')}/${bits}`
}

function deriveAccessNetworkOptions(network: Awaited<ReturnType<typeof fetchNetworkOverview>>): VPNAccessNetworkOption[] {
  const allowedRoles = new Set(['lan', 'internal', 'dmz', 'guest', 'iot'])
  const seen = new Set<string>()
  const options: VPNAccessNetworkOption[] = []
  for (const item of network.interfaces) {
    const profile = network.interface_profiles[item.name]
    const role = profile?.role || 'unassigned'
    const managedLogical = Boolean(profile?.link_managed) && ['vlan', 'bridge', 'dummy'].includes(item.kind)
    if (!allowedRoles.has(role) && !(role === 'unassigned' && managedLogical)) continue
    // Runtime Netlink addresses are preferred. The persisted profile is also
    // consulted because an address observed during a transient link refresh
    // may arrive without its prefix while the desired static CIDR remains
    // available there.
    const addresses = [...new Set([...(item.ipv4 || []), ...(profile?.ipv4 || [])])]
    for (const cidr of addresses) {
      const canonical = canonicalIPv4Network(cidr)
      if (!canonical || seen.has(canonical)) continue
      seen.add(canonical)
      options.push({
        interfaceName: item.name,
        label: profile?.display_name || item.name,
        role: role.toUpperCase(),
        network: canonical,
      })
    }
  }
  return options.sort((left, right) => left.label.localeCompare(right.label, 'pt-BR'))
}

function suggestVPNClientAddress(addresses: string, peerAddresses: string[]): string {
  const serverCIDR = splitList(addresses).find((value) => value.includes('.')) || ''
  const [serverAddress, bitsText] = serverCIDR.split('/')
  const octets = serverAddress?.split('.').map(Number) || []
  const bits = Number(bitsText)
  if (octets.length !== 4 || octets.some((part) => !Number.isInteger(part)) || bits < 1 || bits > 30) return ''
  const server = (((octets[0]! << 24) >>> 0) + (octets[1]! << 16) + (octets[2]! << 8) + octets[3]!) >>> 0
  const mask = (0xffffffff << (32 - bits)) >>> 0
  const network = (server & mask) >>> 0
  const broadcast = (network | (~mask >>> 0)) >>> 0
  const used = new Set(peerAddresses.flatMap(splitList).map((value) => value.split('/')[0]))
  for (let value = network + 1; value < broadcast && value < network + 4096; value += 1) {
    const candidate = [(value >>> 24) & 255, (value >>> 16) & 255, (value >>> 8) & 255, value & 255].join('.')
    if (value !== server && !used.has(candidate)) return `${candidate}/32`
  }
  return ''
}

export function formatVPNBytes(value: number): string {
  if (!Number.isFinite(value) || value <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  const index = Math.min(Math.floor(Math.log(value) / Math.log(1024)), units.length - 1)
  return `${(value / 1024 ** index).toLocaleString('pt-BR', { maximumFractionDigits: index ? 1 : 0 })} ${units[index]}`
}

export function formatHandshake(value?: string): string {
  if (!value) return 'Nunca confirmado'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return 'Horário inválido'
  return date.toLocaleString('pt-BR')
}

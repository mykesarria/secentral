<script setup lang="ts">
import { computed, ref } from 'vue'

import UiConfirmDialog from '@/shared/ui/UiConfirmDialog.vue'
import UiSelect from '@/shared/ui/UiSelect.vue'
import UiSwitch from '@/shared/ui/UiSwitch.vue'
import { formatHandshake, formatVPNBytes, useVPN } from './useVPN'
import type { VPNControlAction, VPNPeerMode, VPNTab } from './types'
import './vpn.css'

const vpn = useVPN()
const pendingAction = ref<VPNControlAction | null>(null)
const peerModeOptions = [
  { value: 'remote_access', label: 'Dispositivo remoto', description: 'Notebook, celular ou computador acessando redes do SECENTRAL.' },
  { value: 'site_to_site', label: 'Ligação entre filiais', description: 'Roteia redes internas dos dois locais nos dois sentidos.' },
] as const
const actionCopy = computed(() => ({
  enable: { title: 'Ativar a VPN?', message: 'O túnel será iniciado agora e voltará automaticamente após reinicializações.', label: 'Ativar VPN' },
  disable: { title: 'Desativar a VPN?', message: 'O túnel será interrompido e não voltará automaticamente no próximo boot.', label: 'Desativar VPN' },
  start: { title: 'Iniciar o túnel?', message: 'A configuração persistida será aplicada e a interface secentral-wg0 será verificada.', label: 'Iniciar túnel' },
  stop: { title: 'Interromper o túnel?', message: 'As conexões WireGuard atuais serão encerradas; a configuração permanecerá salva.', label: 'Interromper' },
  restart: { title: 'Reiniciar o túnel?', message: 'Os pares perderão conectividade brevemente enquanto a configuração é reaplicada.', label: 'Reiniciar' },
}[pendingAction.value || 'start']))

function selectTab(tab: VPNTab) { vpn.activeTab.value = tab }
function requestControl(action: VPNControlAction) { pendingAction.value = action }
function confirmControl() {
  const action = pendingAction.value
  pendingAction.value = null
  if (action) void vpn.control(action)
}
function setProvisionMode(value: string | number) {
  vpn.provisionForm.mode = value === 'site_to_site' ? 'site_to_site' : 'remote_access'
  if (vpn.provisionForm.mode === 'site_to_site') vpn.provisionForm.internetAccess = false
}
function peerAccessLabel(peer: { access_networks: string[]; internet_access: boolean }) {
  return [...peer.access_networks, ...(peer.internet_access ? ['Internet'] : [])].join(', ')
}
function setPeerMode(peer: { mode: VPNPeerMode; internetAccess: boolean }, value: string | number) {
  peer.mode = value === 'site_to_site' ? 'site_to_site' : 'remote_access'
  if (peer.mode === 'site_to_site') peer.internetAccess = false
}
</script>

<template>
  <div id="page-vpn" class="page vpn-page" data-native-view="vpn" data-feature-status="wireguard-complete" :aria-busy="vpn.loading.value || Boolean(vpn.busy.value)">
    <header class="vpn-heading">
      <div>
        <span class="vpn-eyebrow">Conectividade segura</span>
        <h1>VPN WireGuard</h1>
        <p>Túnel gerenciado com estado real, recuperação no boot e identidade privada protegida pelo Net-Daemon.</p>
      </div>
      <div class="vpn-heading-actions">
        <button type="button" class="btn btn-ghost" :disabled="vpn.loading.value || Boolean(vpn.busy.value)" @click="vpn.load(true)">
          {{ vpn.loading.value ? 'Atualizando…' : 'Atualizar estado' }}
        </button>
        <button type="button" class="btn btn-ghost" :disabled="vpn.loading.value || Boolean(vpn.busy.value)" @click="vpn.runGuidedTest">Testar VPN</button>
        <button
          v-if="vpn.overview.value.configured && !vpn.overview.value.active"
          type="button" class="btn btn-primary" :disabled="!vpn.canAdmin.value || Boolean(vpn.busy.value)"
          @click="requestControl(vpn.overview.value.enabled ? 'start' : 'enable')"
        >{{ vpn.busy.value ? 'Processando…' : (vpn.overview.value.enabled ? 'Iniciar túnel' : 'Ativar VPN') }}</button>
        <button
          v-else-if="vpn.overview.value.active"
          type="button" class="btn btn-danger" :disabled="!vpn.canAdmin.value || Boolean(vpn.busy.value)"
          @click="requestControl(vpn.overview.value.enabled ? 'disable' : 'stop')"
        >{{ vpn.busy.value ? 'Processando…' : (vpn.overview.value.enabled ? 'Desativar VPN' : 'Parar túnel') }}</button>
      </div>
    </header>

    <div class="tabs vpn-tabs" role="tablist" aria-label="Seções da VPN">
      <button v-for="item in ([['overview', 'Visão geral'], ['configuration', 'Configuração'], ['peers', 'Pares e acessos'], ['test', 'Teste guiado']] as const)" :key="item[0]" type="button" :class="['tab', { active: vpn.activeTab.value === item[0] }]" role="tab" :aria-selected="vpn.activeTab.value === item[0]" @click="selectTab(item[0])">{{ item[1] }}</button>
    </div>

    <div v-if="vpn.error.value" class="vpn-alert is-error" role="alert">
      <i data-lucide="circle-alert" aria-hidden="true"></i><div><strong>Operação não concluída</strong><span>{{ vpn.error.value }}</span></div>
    </div>
    <div v-if="vpn.notice.value" class="vpn-alert is-success" aria-live="polite">
      <i data-lucide="circle-check" aria-hidden="true"></i><div><strong>VPN atualizada</strong><span>{{ vpn.notice.value }}</span></div>
    </div>
    <div v-for="issue in vpn.overview.value.issues" :key="issue" class="vpn-alert is-warning">
      <i data-lucide="triangle-alert" aria-hidden="true"></i><div><strong>Atenção operacional</strong><span>{{ issue }}</span></div>
    </div>

    <section v-show="vpn.activeTab.value === 'overview'" class="vpn-section">
      <div class="stats-strip vpn-stats">
        <div class="stat-cell"><div class="stat-label">Serviço</div><div :class="['stat-val', vpn.overview.value.active ? 'ok' : 'warn']">{{ vpn.serviceLabel.value }}</div><span>{{ vpn.overview.value.enabled ? 'retorna no boot' : 'inicialização manual' }}</span></div>
        <div class="stat-cell"><div class="stat-label">Interface</div><div class="stat-val mono">{{ vpn.overview.value.interface_name }}</div><span>{{ vpn.overview.value.addresses.join(', ') || 'sem endereço' }}</span></div>
        <div class="stat-cell"><div class="stat-label">Acesso roteado</div><div :class="['stat-val', vpn.overview.value.remote_access_ready ? 'ok' : 'warn']">{{ vpn.overview.value.remote_access_ready ? 'Pronto' : 'Pendente' }}</div><span>{{ vpn.overview.value.operating_mode === 'gateway' ? 'remoto e entre filiais' : 'modo Host' }}</span></div>
        <div class="stat-cell"><div class="stat-label">Pares recentes</div><div class="stat-val num">{{ vpn.connectedPeers.value }}/{{ vpn.overview.value.peers.length }}</div><span>handshake nos últimos 3 min</span></div>
        <div class="stat-cell"><div class="stat-label">Recebido</div><div class="stat-val num">{{ formatVPNBytes(vpn.receiveBytes.value) }}</div><span>contadores WireGuard</span></div>
        <div class="stat-cell"><div class="stat-label">Enviado</div><div class="stat-val num">{{ formatVPNBytes(vpn.transmitBytes.value) }}</div><span>contadores WireGuard</span></div>
      </div>

      <div class="vpn-overview-grid">
        <article class="card vpn-card">
          <div class="card-header"><span class="card-title">Identidade do appliance</span><span :class="['pill', vpn.overview.value.configured ? 'pill-ok' : 'pill-warn']">{{ vpn.overview.value.configured ? 'protegida' : 'pendente' }}</span></div>
          <div class="card-body vpn-identity">
            <div class="vpn-fact"><span>Backend</span><strong>WireGuard</strong></div>
            <div class="vpn-fact"><span>Versão</span><strong>{{ vpn.overview.value.version || 'não detectada' }}</strong></div>
            <div class="vpn-fact"><span>Erros da interface RX / TX</span><strong>{{ vpn.overview.value.receive_errors.toLocaleString('pt-BR') }} / {{ vpn.overview.value.transmit_errors.toLocaleString('pt-BR') }}</strong></div>
            <div class="vpn-public-key">
              <span>Chave pública</span>
              <code>{{ vpn.overview.value.public_key || 'Gerada na primeira configuração' }}</code>
              <button v-if="vpn.overview.value.public_key" type="button" class="btn btn-ghost" @click="vpn.copyPublicKey">Copiar</button>
            </div>
            <p class="vpn-secret-note"><i data-lucide="lock-keyhole" aria-hidden="true"></i>A chave privada permanece em arquivo root-only e nunca é enviada ao navegador ou gravada na auditoria.</p>
          </div>
        </article>

        <article class="card vpn-card">
          <div class="card-header"><span class="card-title">Proteção de acesso</span><span class="pill pill-ok">Guard rail ativo</span></div>
          <div class="card-body vpn-guard-list">
            <div><i data-lucide="route" aria-hidden="true"></i><div><strong>Rotas separadas por cliente</strong><span>O servidor aceita somente os endereços pertencentes ao par; o cliente recebe apenas as LANs/VLANs escolhidas e, opcionalmente, a Internet.</span></div></div>
            <div><i data-lucide="shield-check" aria-hidden="true"></i><div><strong>Aplicação transacional</strong><span>Arquivo, serviço e regras VPN do firewall precisam passar; qualquer falha restaura o estado anterior.</span></div></div>
            <div><i data-lucide="history" aria-hidden="true"></i><div><strong>Recuperação no boot</strong><span>{{ vpn.overview.value.enabled ? 'Habilitada e confirmada pelo systemd.' : 'Desativada; o túnel depende de início manual.' }}</span></div></div>
            <div><i data-lucide="brick-wall" aria-hidden="true"></i><div><strong>Firewall integrado</strong><span>{{ vpn.overview.value.firewall_ready ? `Porta UDP ${vpn.overview.value.listen_port} e acessos selecionados confirmados.` : 'A política VPN ainda não foi confirmada no firewall.' }}</span></div></div>
          </div>
        </article>
      </div>

      <article class="card vpn-card vpn-runtime-card">
        <div class="card-header">
          <span class="card-title">Pares e handshakes</span>
          <div class="vpn-card-actions">
            <button v-if="vpn.overview.value.active" type="button" class="btn btn-ghost" :disabled="!vpn.canAdmin.value || Boolean(vpn.busy.value)" @click="requestControl('restart')">Reiniciar túnel</button>
            <button type="button" class="btn btn-ghost" @click="selectTab('peers')">Gerenciar pares</button>
          </div>
        </div>
        <div class="vpn-table-wrap">
          <table class="vpn-peer-table">
            <thead><tr><th>Par</th><th>Estado</th><th>Endpoint</th><th>Último handshake</th><th>Tráfego</th><th>Redes</th></tr></thead>
            <tbody>
              <tr v-for="peer in vpn.overview.value.peers" :key="peer.id">
                <td><strong>{{ peer.name }}</strong><span class="vpn-peer-kind">{{ peer.mode === 'site_to_site' ? 'Entre filiais' : 'Dispositivo remoto' }}</span><code>{{ peer.public_key.slice(0, 10) }}…{{ peer.public_key.slice(-6) }}</code></td>
                <td><span :class="['vpn-peer-state', { online: peer.connected }]">{{ peer.connected ? 'Recente' : 'Sem sessão' }}</span></td>
                <td><code>{{ peer.endpoint || 'passivo' }}</code></td>
                <td>{{ formatHandshake(peer.latest_handshake) }}</td>
                <td><span>↓ {{ formatVPNBytes(peer.receive_bytes) }}</span><span>↑ {{ formatVPNBytes(peer.transmit_bytes) }}</span></td>
                <td><code>{{ peerAccessLabel(peer) || peer.allowed_ips.join(', ') }}</code></td>
              </tr>
              <tr v-if="!vpn.overview.value.peers.length"><td colspan="6" class="vpn-empty">Nenhum par configurado. A identidade local pode ser preparada antes de adicionar o primeiro destino.</td></tr>
            </tbody>
          </table>
        </div>
      </article>
    </section>

    <form v-show="vpn.activeTab.value === 'configuration'" class="vpn-section" @submit.prevent="vpn.save">
      <article class="card vpn-card">
        <div class="card-header"><div><span class="card-title">Interface gerenciada</span><small>Um único túnel SECENTRAL nesta fase WireGuard-first.</small></div><code class="vpn-interface-chip">secentral-wg0</code></div>
        <div class="card-body vpn-form-grid">
          <label class="vpn-field vpn-field-wide"><span>Endereços da interface</span><input v-model.trim="vpn.form.addresses" type="text" placeholder="10.44.0.1/24, fd44::1/64" autocomplete="off" spellcheck="false"><small>Prefixos locais canônicos, separados por vírgula.</small></label>
          <label class="vpn-field vpn-field-wide"><span>Endpoint público do SECENTRAL</span><input v-model.trim="vpn.form.publicEndpoint" type="text" placeholder="vpn.seudominio.net:51820 ou 203.0.113.10:51820" autocomplete="off" spellcheck="false"><small>Domínio não é obrigatório: use o IPv4 público atual com a porta, por exemplo 203.0.113.10:51820. Em roteadores com NAT, encaminhe esta mesma porta UDP para o IP da WAN do SECENTRAL.</small></label>
          <label class="vpn-field"><span>Porta UDP de escuta</span><input v-model.number="vpn.form.listenPort" type="number" min="1" max="65535" inputmode="numeric"><small>Use uma porta fixa; ela deve ser igual à porta do endpoint público.</small></label>
          <label class="vpn-field"><span>MTU</span><input v-model.number="vpn.form.mtu" type="number" min="576" max="9000" inputmode="numeric"><small>1420 é um ponto de partida comum.</small></label>
          <label class="vpn-field vpn-field-wide"><span>DNS do túnel <em>opcional</em></span><input v-model.trim="vpn.form.dns" type="text" placeholder="10.44.0.53" autocomplete="off" spellcheck="false"><small>Aplicado somente quando o host possui uma implementação confiável de resolvconf.</small></label>
          <div class="vpn-boot-control vpn-field-wide">
            <div><strong>Ativar e recuperar automaticamente no boot</strong><span>Habilita o túnel e sua política de firewall depois que toda a configuração passar pela verificação.</span></div>
            <UiSwitch :checked="vpn.form.enabled" :disabled="!vpn.canAdmin.value" aria-label="Recuperar a VPN automaticamente no boot" @toggle="vpn.form.enabled = $event" />
          </div>
        </div>
      </article>
      <div class="vpn-form-actions"><span v-if="!vpn.canAdmin.value">Somente administradores podem alterar a VPN.</span><button type="button" class="btn btn-ghost" @click="selectTab('overview')">Cancelar</button><button type="submit" class="btn btn-primary" :disabled="!vpn.canAdmin.value || Boolean(vpn.busy.value)">{{ vpn.busy.value === 'save' ? 'Aplicando e verificando…' : 'Salvar e aplicar' }}</button></div>
    </form>

    <form v-show="vpn.activeTab.value === 'peers'" class="vpn-section" @submit.prevent="vpn.save">
      <div class="vpn-peer-heading"><div><h2>Pares e redes remotas</h2><p>Gere um perfil pronto para dispositivo ou filial, ou cadastre a chave pública de um par que já possui identidade própria.</p></div><div class="vpn-card-actions"><button type="button" class="btn btn-ghost" :disabled="!vpn.canAdmin.value" @click="vpn.addPeer">Cadastrar chave existente</button><button type="button" class="btn btn-primary" :disabled="!vpn.canAdmin.value || !vpn.overview.value.configured || !vpn.overview.value.public_endpoint" title="Salve primeiro a configuração base e o endpoint público" @click="vpn.openProvision">Gerar novo par</button></div></div>

      <article v-if="vpn.provisionOpen.value" class="card vpn-card vpn-provision-card">
        <div class="card-header"><div><span class="card-title">Novo perfil WireGuard</span><small>Crie um dispositivo remoto ou uma ligação roteada entre duas filiais. A chave privada será entregue uma única vez.</small></div><button type="button" class="btn btn-ghost" :disabled="Boolean(vpn.busy.value)" @click="vpn.provisionOpen.value = false">Cancelar</button></div>
        <div class="card-body vpn-form-grid">
          <label class="vpn-field vpn-field-wide"><span>Tipo de ligação</span><UiSelect :model-value="vpn.provisionForm.mode" :options="peerModeOptions" @update:model-value="setProvisionMode" /><small>{{ vpn.provisionForm.mode === 'site_to_site' ? 'As redes locais e remotas serão liberadas pelo firewall nos dois sentidos.' : 'O dispositivo poderá acessar somente as redes locais selecionadas.' }}</small></label>
          <label class="vpn-field"><span>Nome do dispositivo</span><input v-model.trim="vpn.provisionForm.name" type="text" maxlength="80" placeholder="Notebook da administração" autocomplete="off"></label>
          <label class="vpn-field"><span>Endereço dentro da VPN</span><input v-model.trim="vpn.provisionForm.address" type="text" placeholder="10.44.0.2/32" autocomplete="off" spellcheck="false"><small>O SECENTRAL sugere o próximo endereço livre da rede do túnel.</small></label>
          <label v-if="vpn.provisionForm.mode === 'site_to_site'" class="vpn-field vpn-field-wide"><span>Redes internas da filial remota</span><input v-model.trim="vpn.provisionForm.remoteNetworks" type="text" placeholder="192.168.80.0/24, 192.168.90.0/24" autocomplete="off" spellcheck="false"><small>Prefixos roteados que existem atrás do gateway WireGuard remoto. Não podem se sobrepor às redes locais.</small></label>
          <div class="vpn-field vpn-field-wide">
            <span>LANs e VLANs que este cliente poderá acessar</span>
            <div v-if="vpn.accessNetworkOptions.value.length" class="vpn-access-grid">
              <label v-for="network in vpn.accessNetworkOptions.value" :key="network.network" :class="['vpn-access-option', { selected: vpn.provisionForm.accessNetworks.includes(network.network) }]">
                <input type="checkbox" :checked="vpn.provisionForm.accessNetworks.includes(network.network)" @change="vpn.toggleProvisionNetwork(network.network)">
                <span><strong>{{ network.label }}</strong><small>{{ network.role }} · {{ network.interfaceName }} · {{ network.network }}</small></span>
              </label>
            </div>
            <div v-else class="vpn-inline-empty">Nenhuma interface LAN/VLAN IPv4 foi encontrada. Classifique e enderece a rede na tela Rede.</div>
          </div>
          <div v-if="vpn.provisionForm.mode === 'remote_access'" class="vpn-boot-control vpn-field-wide">
            <div><strong>Usar a Internet através do SECENTRAL</strong><span>Envia todo o IPv4 do cliente pelo túnel e usa o NAT do Gateway. Não libera LANs/VLANs: selecione-as acima se o cliente precisar delas.</span></div>
            <UiSwitch :checked="vpn.provisionForm.internetAccess" :disabled="vpn.overview.value.operating_mode !== 'gateway'" aria-label="Permitir Internet pelo SECENTRAL" @toggle="vpn.provisionForm.internetAccess = $event" />
          </div>
          <label class="vpn-field"><span>Keepalive</span><input v-model.number="vpn.provisionForm.persistentKeepalive" type="number" min="0" max="65535" inputmode="numeric"><small>25 s funciona bem para clientes atrás de NAT.</small></label>
        </div>
        <div class="vpn-provision-actions"><span v-if="vpn.overview.value.operating_mode !== 'gateway'">No modo Host é possível testar o túnel local, mas redes roteadas exigem modo Gateway.</span><button type="button" class="btn btn-primary" :disabled="Boolean(vpn.busy.value) || !vpn.provisionForm.name || !vpn.provisionForm.address" @click="vpn.provision">{{ vpn.busy.value === 'provision' ? 'Gerando e aplicando…' : (vpn.provisionForm.mode === 'site_to_site' ? 'Gerar perfil da filial e aplicar' : 'Gerar perfil e aplicar') }}</button></div>
      </article>

      <article v-for="(peer, index) in vpn.form.peers" :key="peer.id" class="card vpn-card vpn-peer-editor">
        <div class="card-header"><div><span class="card-title">{{ peer.name || `Novo par ${index + 1}` }}</span><small>ID estável: {{ peer.id }}</small></div><button type="button" class="btn btn-danger" :disabled="!vpn.canAdmin.value" @click="vpn.removePeer(index)">Remover</button></div>
        <div class="card-body vpn-form-grid">
          <label class="vpn-field vpn-field-wide"><span>Tipo de ligação</span><UiSelect :model-value="peer.mode" :options="peerModeOptions" @update:model-value="setPeerMode(peer, $event)" /><small>Site-to-site libera o fluxo local → filial e filial → redes locais explicitamente escolhidas.</small></label>
          <label class="vpn-field"><span>Nome</span><input v-model.trim="peer.name" type="text" maxlength="80" placeholder="Filial Centro" autocomplete="off"></label>
          <label class="vpn-field"><span>Endpoint do par <em>opcional</em></span><input v-model.trim="peer.endpoint" type="text" placeholder="site-remoto.exemplo.net:51820" autocomplete="off" spellcheck="false"><small>Deixe vazio para notebook/celular de acesso remoto. Preencha apenas para um par com endereço fixo (site-to-site), sempre como host:porta ou [IPv6]:porta.</small></label>
          <label class="vpn-field vpn-field-wide"><span>Chave pública do par</span><input v-model.trim="peer.publicKey" type="text" maxlength="44" placeholder="Base64 com 44 caracteres" autocomplete="off" spellcheck="false"></label>
          <label class="vpn-field vpn-field-wide"><span>Endereços pertencentes ao par</span><input v-model.trim="peer.allowedIPs" type="text" placeholder="10.44.0.2/32 ou 10.80.0.0/24 para uma filial" autocomplete="off" spellcheck="false"><small>Define o que existe do outro lado do túnel. Para um único dispositivo, use seu endereço VPN /32.</small></label>
          <label class="vpn-field vpn-field-wide"><span>LANs/VLANs locais liberadas para este par</span><input v-model.trim="peer.accessNetworks" type="text" placeholder="10.77.20.0/24, 192.168.50.0/24" autocomplete="off" spellcheck="false"><small>Estas redes são aplicadas também no firewall; acesso roteado exige modo Gateway.</small></label>
          <div v-if="peer.mode === 'remote_access'" class="vpn-boot-control vpn-field-wide"><div><strong>Internet pelo SECENTRAL</strong><span>Permite ao par usar a WAN e o NAT do Gateway, sem liberar LANs/VLANs.</span></div><UiSwitch :checked="peer.internetAccess" :disabled="vpn.overview.value.operating_mode !== 'gateway'" :aria-label="`Internet para ${peer.name || peer.id}`" @toggle="peer.internetAccess = $event" /></div>
          <label class="vpn-field"><span>Keepalive persistente</span><input v-model.number="peer.persistentKeepalive" type="number" min="0" max="65535" inputmode="numeric"><small>25 s é recomendado quando o par está atrás de NAT; 0 desativa.</small></label>
        </div>
      </article>
      <div v-if="!vpn.form.peers.length" class="card vpn-empty-card"><i data-lucide="users" aria-hidden="true"></i><strong>Nenhum par adicionado</strong><span>Você pode salvar a identidade local primeiro ou adicionar agora o primeiro destino remoto.</span></div>
      <div class="vpn-form-actions"><span v-if="!vpn.canAdmin.value">Somente administradores podem alterar os pares.</span><button type="button" class="btn btn-ghost" @click="selectTab('overview')">Cancelar</button><button type="submit" class="btn btn-primary" :disabled="!vpn.canAdmin.value || Boolean(vpn.busy.value)">{{ vpn.busy.value === 'save' ? 'Aplicando e verificando…' : 'Salvar pares e aplicar' }}</button></div>
    </form>

    <section v-show="vpn.activeTab.value === 'test'" class="vpn-section vpn-test-layout">
      <article class="card vpn-card">
        <div class="card-header"><div><span class="card-title">Verificação da VPN</span><small>Estado real do serviço, firewall, roteamento, handshake e tráfego.</small></div><button type="button" class="btn btn-primary" :disabled="vpn.loading.value || Boolean(vpn.busy.value)" @click="vpn.load(true)">{{ vpn.loading.value ? 'Verificando…' : 'Verificar agora' }}</button></div>
        <div class="card-body vpn-check-list">
          <div v-for="check in vpn.testChecks.value" :key="check.label" :class="['vpn-check-row', { passed: check.ok }]">
            <i :data-lucide="check.ok ? 'circle-check' : 'circle-dashed'" aria-hidden="true"></i>
            <div><strong>{{ check.label }}</strong><span>{{ check.detail }}</span></div>
            <span>{{ check.ok ? 'OK' : 'Pendente' }}</span>
          </div>
        </div>
      </article>

      <article class="card vpn-card vpn-test-guide">
        <div class="card-header"><span class="card-title">Teste simples em três passos</span><span :class="['pill', vpn.overview.value.remote_access_ready ? 'pill-ok' : 'pill-warn']">{{ vpn.overview.value.remote_access_ready ? 'infraestrutura pronta' : 'prepare os itens pendentes' }}</span></div>
        <div class="card-body">
          <ol>
            <li><span>1</span><div><strong>Importe e ative o perfil</strong><p>No dispositivo remoto, abra o aplicativo WireGuard, importe o arquivo gerado pelo SECENTRAL e ative o túnel.</p></div></li>
            <li><span>2</span><div><strong>Confirme o túnel</strong><p>Envie um ping para <code>{{ vpn.serverTestAddress.value || 'o endereço do SECENTRAL dentro da VPN' }}</code>. Este teste usa uma permissão ICMP estreita e confirma chave, endpoint e retorno.</p></div></li>
            <li><span>3</span><div><strong>Confirme a LAN/VLAN</strong><p>Envie um ping ou abra um serviço de outro equipamento dentro de uma das redes liberadas. Use um dispositivo da rede, não o endereço de rede terminado em <code>.0/24</code>.</p></div></li>
          </ol>
          <div class="vpn-test-result"><strong>Critério de aprovação</strong><span>Handshake recente + contadores RX/TX maiores que zero comprovam o túnel. O acesso ao segundo equipamento comprova também o roteamento e a política LAN/VLAN.</span></div>
        </div>
      </article>

      <article class="card vpn-card vpn-test-peers">
        <div class="card-header"><span class="card-title">Resultado por par</span><button type="button" class="btn btn-ghost" @click="selectTab('peers')">Gerenciar pares</button></div>
        <div class="card-body">
          <div v-for="peer in vpn.overview.value.peers" :key="peer.id" class="vpn-test-peer-row"><span :class="['nav-dot', peer.connected ? '' : 'gray']"></span><div><strong>{{ peer.name }}</strong><small>{{ peerAccessLabel(peer) || 'Somente túnel' }}</small></div><div><strong>{{ peer.connected ? 'Handshake recente' : 'Ainda não conectado' }}</strong><small>↓ {{ formatVPNBytes(peer.receive_bytes) }} · ↑ {{ formatVPNBytes(peer.transmit_bytes) }}</small></div></div>
          <div v-if="!vpn.overview.value.peers.length" class="vpn-inline-empty">Crie um par para iniciar o teste.</div>
        </div>
      </article>
    </section>

    <div v-if="vpn.generatedProfile.value" class="vpn-profile-backdrop" role="presentation" @click.self="vpn.closeGeneratedProfile">
      <section class="vpn-profile-dialog" role="dialog" aria-modal="true" aria-labelledby="vpn-profile-title">
        <div class="vpn-profile-heading"><div><span class="vpn-eyebrow">Entrega única</span><h2 id="vpn-profile-title">Perfil WireGuard pronto</h2><p>Baixe ou copie agora. Ao fechar, a chave privada será descartada e não poderá ser recuperada pelo SECENTRAL.</p></div><button type="button" class="btn btn-ghost" @click="vpn.closeGeneratedProfile">Fechar</button></div>
        <textarea :value="vpn.generatedProfile.value.client_config" rows="13" readonly spellcheck="false" aria-label="Configuração WireGuard gerada"></textarea>
        <div class="vpn-profile-warning"><i data-lucide="key-round" aria-hidden="true"></i><span>Este conteúdo concede acesso à rede selecionada. Não envie por canais públicos nem salve em locais compartilhados.</span></div>
        <div class="vpn-profile-actions"><button type="button" class="btn btn-ghost" @click="vpn.copyGeneratedProfile">Copiar perfil</button><button type="button" class="btn btn-primary" @click="vpn.downloadGeneratedProfile">Baixar {{ vpn.generatedProfile.value.file_name }}</button></div>
      </section>
    </div>

    <UiConfirmDialog id="vpn-control-confirm" :open="Boolean(pendingAction)" :title="actionCopy.title" :message="actionCopy.message" :confirm-label="actionCopy.label" :tone="pendingAction === 'disable' || pendingAction === 'stop' ? 'danger' : 'warning'" @confirm="confirmControl" @cancel="pendingAction = null" />
  </div>
</template>

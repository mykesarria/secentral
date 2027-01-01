import type {
  TetragonCoverageArea,
  TetragonIntegrityTarget,
  TetragonMode,
  TetragonModeDescription,
  TetragonManagedPolicy,
  TetragonScopeItem,
} from './types'

// ── Category labels used by normalized API events ───────────────────────────

export const tetragonCategoryLabels = {
  all: 'Todas as categorias',
  process: 'Processo',
  file: 'Arquivo',
  privilege: 'Privilégio',
  ebpf: 'Kernel/eBPF',
  network: 'Rede local',
  other: 'Outro sinal',
} as const

// ── Mode descriptions (Host vs Gateway) ─────────────────────────────────────

export const tetragonModeDescriptions: Record<TetragonMode, TetragonModeDescription> = {
  host: {
    title: 'Proteção do próprio host',
    summary:
      'Observa processos, arquivos, privilégios, módulos e sockets locais da máquina protegida.',
    coverage: [
      'Execução e término de processos',
      'Alterações em caminhos sensíveis',
      'Escalada de privilégios e capabilities',
      'Carga de módulos e programas eBPF',
    ],
    boundary: 'O tráfego de rede continua sob nftables, conntrack, Unbound e Suricata.',
  },
  gateway: {
    title: 'Integridade do appliance gateway',
    summary: 'Observa o sistema operacional e os serviços executados no firewall de borda.',
    coverage: [
      'Processos do Manager e Net-Daemon',
      'Arquivos de configuração do appliance',
      'Alterações em serviços e binários',
      'Conexões originadas ou terminadas no gateway',
    ],
    boundary:
      'Pacotes apenas encaminhados entre LAN e WAN permanecem no domínio do Suricata e do nftables.',
  },
}

// ── Coverage areas (eBPF signal types) ──────────────────────────────────────

export const tetragonCoverageAreas: TetragonCoverageArea[] = [
  {
    key: 'process',
    label: 'Processos',
    description: 'Execuções, argumentos, árvore de parentesco e identidade.',
    signal: 'exec / exit',
  },
  {
    key: 'file',
    label: 'Arquivos',
    description: 'Leitura e escrita em caminhos críticos selecionados.',
    signal: 'open / write',
  },
  {
    key: 'privilege',
    label: 'Privilégios',
    description: 'Capabilities, mudanças de credencial e chamadas sensíveis.',
    signal: 'capability / syscall',
  },
  {
    key: 'ebpf',
    label: 'Kernel e eBPF',
    description: 'Módulos, programas BPF e alterações no plano de runtime.',
    signal: 'module / bpf',
  },
  {
    key: 'network',
    label: 'Rede local',
    description: 'Sockets criados por processos executados neste sistema.',
    signal: 'connect / accept',
  },
]

// ── Integrity targets ────────────────────────────────────────────────────────

export const tetragonIntegrityTargets: TetragonIntegrityTarget[] = [
  {
    path: '/etc/secentral',
    purpose: 'Configuração do Manager, Net-Daemon e módulos',
    event: 'escrita, renomeação e remoção',
  },
  {
    path: '/usr/local/bin/secentral-*',
    purpose: 'Binários próprios do SECENTRAL',
    event: 'alteração e execução',
  },
  {
    path: '/etc/systemd/system',
    purpose: 'Unidades e dependências dos serviços',
    event: 'escrita e troca de arquivo',
  },
  {
    path: '/etc/ssh',
    purpose: 'Configuração de acesso administrativo',
    event: 'escrita e remoção',
  },
]

// ── Managed policies ──────────────────────────────────────────────────────────

export const tetragonManagedPolicies: TetragonManagedPolicy[] = [
  {
    id: 'observe-sensitive-paths',
    title: 'Observar caminhos sensíveis',
    description:
      'Gera eventos quando processos escrevem em configurações e caminhos sensíveis definidos pelo SECENTRAL.',
    mode: 'observability',
  },
  {
    id: 'observe-privilege-change',
    title: 'Observar mudanças de privilégio',
    description:
      'Destaca mudanças de capabilities efetivas durante a execução, sem executar ação de bloqueio.',
    mode: 'observability',
  },
]

// ── Scope items (legacy "Escopo e proteção" tab) ─────────────────────────────

export const tetragonScopeItems: TetragonScopeItem[] = [
  {
    marker: 'HOST',
    title: 'Modo Host',
    description: 'Observa processos, arquivos, privilégios e sockets criados nesta máquina.',
  },
  {
    marker: 'GATEWAY',
    title: 'Modo Gateway',
    description: 'Protege a integridade do appliance e dos serviços locais do SECENTRAL.',
  },
  {
    marker: 'LIMITE',
    title: 'Tráfego encaminhado',
    description:
      'Pacotes LAN/WAN em encaminhamento continuam sob nftables, conntrack e Suricata.',
  },
]

export const tetragonDataBoundary = [
  'A tela lê somente o log JSON atual do Tetragon, com limite de tamanho e de eventos.',
  'Argumentos de processos passam por redação adicional antes de chegar ao navegador.',
  'O socket gRPC permanece local e não é exposto pela interface web.',
  'A S7 gerencia duas TracingPolicies fixas de observabilidade; YAML arbitrário não é aceito pela interface.',
  'Ações automáticas de enforcement não são oferecidas nesta versão; esta tela contém apenas controles operacionais reais de observabilidade.',
]

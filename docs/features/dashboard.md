# Tela Dashboard

A Dashboard é a visão operacional inicial do SECENTRAL. Ela consolida métricas
do Linux e do Net-Daemon, estado dos serviços, interfaces de rede, conntrack e
atualizações APT. Em `/app`, a implementação é Vue nativa; o HTML histórico
continua preservado em `/dashboard` como fallback.

## Implementação Vue nativa

```text
webui/src/features/dashboard/
├── components/
│   ├── DashboardServicesCard.vue
│   └── DashboardUpdatesModal.vue
├── DashboardView.vue
├── dashboard.api.ts
├── dashboard.css
├── dashboard.utils.ts
├── types.ts
├── useDashboard.ts
└── useDashboardCharts.ts
```

- `DashboardView.vue` mantém a composição e os IDs validados;
- `useDashboard.ts` controla SSE, fallback HTTP, relógio, estado e updates;
- `useDashboardCharts.ts` possui os quatro gráficos Chart.js e sua animação;
- `dashboard.api.ts` isola `/api/metrics`, `/api/dashboard/timeline` e
  `/api/system/updates`;
- `dashboard.utils.ts` normaliza respostas defensivamente;
- os componentes separam a lista de serviços e o overlay de updates;
- `dashboard.css` contém os estilos históricos pertencentes à tela e as classes
  que substituem os antigos estilos inline.

## Fluxo de métricas

Ao montar a aplicação, a feature consulta `GET /api/metrics` para obter um
estado inicial e abre `GET /api/ws/metrics` com `EventSource`. Cada envelope SSE
possui o formato:

```json
{
  "type": "metrics",
  "payload": {},
  "ts": 1785250000000
}
```

O timestamp do servidor sincroniza o relógio exibido na topbar. Uma perda do
stream altera o estado visual para reconexão e tenta abrir o SSE novamente
depois de cinco segundos. Navegar para outra guia interrompe apenas a animação
dos gráficos; o stream continua ativo porque alimenta também a topbar, o modo
Host/Gateway e informações compartilhadas.

## Dados apresentados

- CPU, temperatura, RAM, disco e uptime;
- download/upload no modo Host e entrada WAN/saída LAN no modo Gateway;
- I/O de disco e histórico de tráfego;
- decisões DNS bloqueadas e permitidas pelo Unbound/RPZ;
- capacidade do conntrack e totais TCP/UDP em todos os estados;
- estado, PID, CPU e memória de seis serviços;
- interface principal, endereços IPv4/IPv6, gateways IPv4/IPv6 e DNS;
- total, segurança, kernel e pacotes atualizáveis pelo APT.

As legendas usam a cor real de cada série, e o indicador de serviço distingue
ativo, inativo/erro e ainda não informado. A grade limita a altura intrínseca
do canvas de I/O e usa espaçamento compacto entre os seis serviços para que uma
coluna não crie espaço vazio nas demais. A coluna de estado usa a altura
disponível para que “Updates do Sistema” termine na mesma linha visual de
“Serviços do Sistema”; o espaço adicional pertence à área central do anel, sem
separar os grupos de informação e ações.

Os totais TCP e UDP são lidos das mesmas tabelas Netlink IPv4/IPv6 usadas pela
tela de Conexões. `/proc/sys/net/netfilter/nf_conntrack_count` permanece apenas
como fallback do total quando o kernel não disponibiliza a fotografia
detalhada.

As métricas de interface preservam o primeiro IPv4 e todos os endereços IPv6.
A Dashboard prefere um IPv6 global ao link-local para a linha compacta e exibe
IPv4 e IPv6 juntos quando ambos existem. O gateway IPv6 é consultado pela rota
default Netlink e não substitui nem oculta o gateway IPv4.

O cartão **Bloqueios DNS** apresenta o contador cumulativo de ações de bloqueio
do Unbound/RPZ desde o início do Manager. A fonte primária é o stream dnstap:
o parser aceita respostas sem A/AAAA e classifica como bloqueio apenas um
`NXDOMAIN` com RA desmarcado pelo `rpz-signal-nxdomain-ra`. Um `NXDOMAIN`
legítimo do upstream permanece permitido. Os contadores globais
`num.rpz.action.*` do Unbound continuam como fallback quando o stream exato não
está disponível.

O cartão “Alertas IDS” permanece com `—` porque o contrato atual ainda não
fornece esse agregado temporal. Eventos DNS, pacotes descartados por nftables e
alertas Suricata têm unidades e semânticas diferentes; a Dashboard não soma
essas fontes em um número artificial.

## Gráficos e desempenho

O seletor **Período do Dashboard** fica no topo da página, mantém **Ao vivo**
como padrão e oferece 15 minutos, 1 hora, 6 horas, 24 horas, 7 dias e intervalo
personalizado. Ele se aplica aos quatro gráficos e aos resumos que possuem
histórico compatível:

- download/entrada WAN e upload/saída LAN mostram a taxa atual ao vivo e os
  bytes observados no período histórico;
- Bloqueios DNS mostra o contador cumulativo dnstap do Manager ao vivo e a soma
  dos deltas persistidos no período;
- CPU, memória, ocupação do disco, I/O e conntrack apresentam médias ponderadas
  pelas amostras do período;
- o tráfego total da interface acompanha a soma de download e upload;
- temperatura, uptime, capacidade e protocolos do conntrack, APT, endereços e
  Serviços do Sistema continuam atuais, pois não possuem histórico próprio.

O Manager persiste os deltas dos contadores de bytes das interfaces. Isso evita
estimar o total transferido pela soma de taxas instantâneas e mantém os modos
Host e Gateway coerentes com as interfaces escolhidas para download e upload.
Se houver uma interrupção de coleta maior que a janela de continuidade, o
próximo ponto estabelece uma nova base: o período sem observação fica como
lacuna, nunca é atribuído artificialmente ao último intervalo.

No modo ao vivo, a telemetria e a renderização são desacopladas. Cada amostra
real é mantida com seu timestamp e valor original; o eixo temporal mostra uma
janela móvel de aproximadamente 60 segundos com atraso de apresentação de 2
segundos. Enquanto o backend continua entregando amostras na sua cadência
normal, `requestAnimationFrame` desloca a janela a 30 FPS somente quando
`page-dashboard` está ativa. A amostra destinada aos gráficos entra em um
`shallowRef` dedicado imediatamente; o snapshot reativo usado pelos demais
cards é consolidado durante o tempo ocioso do navegador (`requestIdleCallback`,
com fallback assíncrono). Assim, a atualização geral do Vue não compete no
mesmo instante com o frame realtime. O traço entre pontos reais usa
interpolação cúbica monotônica do Chart.js. Não são criadas médias móveis,
pseudoamostras ou blur de dados para produzir fluidez.

O atraso de 2 segundos segue a mesma estratégia de apresentação usada pelo
widget de tráfego do OPNsense: o próximo ponto real já é conhecido antes de
entrar na borda visível, permitindo movimento contínuo sem antecipar nem
alterar a telemetria. O SECENTRAL implementa essa janela temporal diretamente
sobre Chart.js 4, sem dependência externa de streaming.

No histórico, o frontend faz uma única requisição quando o período muda. O
Manager mantém uma amostra numérica compacta a cada 30 segundos e o SQLite
agrega no máximo 120 intervalos por resposta; a interface solicita 60. Não são
duplicados IPs, processos, nomes de serviço ou payloads. Sem navegador
conectado, o Net-Daemon é consultado somente no instante da próxima amostra,
duas vezes por minuto. A retenção segue **Dias de retenção** em Configurações
(90 dias por padrão), aplicada tanto pelo coletor quanto pelo expurgo manual.

O gráfico **DNS — Bloqueados × Permitidos** preserva contagens discretas. No
modo ao vivo cada ponto é o delta inteiro observado entre dois contadores
cumulativos (`0`, `1`, `2`...), nunca uma fração de consulta; no histórico o
valor é a quantidade de consultas do intervalo agregado. A curva visual pode
ser contínua entre dois pontos inteiros, mas tooltip, eixo e dados armazenados
continuam ancorados nas amostras reais. “Permitidos” significa respostas
recebidas pelo cliente que não carregam o sinal exato de uma política RPZ.
Firewall e IDS permanecem fora desse gráfico porque possuem contratos de evento
próprios; seus registros não são somados a decisões DNS.

Todos os gráficos de linha usam interação por proximidade no eixo temporal e
uma área de acerto ampliada. Assim, o tooltip continua acessível entre os
pontos e não exige que o ponteiro toque exatamente um traço fino. No gráfico
compacto de CPU ele apresenta o percentual da amostra; em Tráfego, I/O e
Bloqueados × Permitidos reúne os valores das séries visíveis no mesmo instante.
Os indicadores de cor dentro do tooltip usam o mesmo ponto circular de 7 px
das legendas, evitando o marcador retangular padrão do Chart.js.

As legendas de Tráfego, I/O e DNS — Bloqueados × Permitidos são controles
semânticos. Um clique oculta a série correspondente e outro clique a restaura,
sem interromper o SSE, o streaming temporal ou o histórico em memória. A legenda
atenuada e o estado `aria-pressed` comunicam a seleção também para navegação por
teclado e tecnologias assistivas.

O stream e os gráficos pertencem somente à feature nativa. Seus controladores
anteriores são removidos do JavaScript de compatibilidade em `/app`, evitando
dois SSEs, dois relógios e duas animações simultâneas.

## Integrações temporárias

A tela Interfaces ainda é um mockup legado, mas recebia dados reais da
Dashboard histórica por uma variável global. Durante esta etapa, a Dashboard
publica o evento `secentral:dashboard-interfaces` com cartões normalizados. O
runtime de compatibilidade possui um único listener que atualiza a tela
Interfaces.

Essa ponte é temporária e explícita. Quando Interfaces for implementada como
feature real, ela deve consumir seu próprio contrato HTTP e a ponte deve ser
removida. A Dashboard nativa não altera filtros, contadores ou DOM da tela
nativa de Conexões.

## Atualizações do sistema

- `GET /api/system/updates` usa o cache normal do backend;
- `GET /api/system/updates?force=true` solicita uma nova verificação;
- ações repetidas ficam desabilitadas enquanto a consulta está em andamento;
- durante uma verificação forçada, o anel e o indicador do botão giram até a
  resposta terminar;
- falhas são exibidas no cartão e no modal sem apagar o último resultado
  válido;
- `updates-modal` pertence à feature Dashboard em `/app` e é retirado dos
  overlays gerados para não duplicar IDs.

## Limite das telas atuais

Todas as telas foram promovidas estruturalmente para Vue. Isso não altera o
grau de conclusão do produto: IDS/IPS, Interfaces e Configurações continuam
parciais; Rotas e DHCP seguem seus contratos próprios. Auditoria e Usuários já
usam backend real. As Blocklists IP também
usam o backend real e foram incorporadas como subguia do Firewall. Os demais
backends e comportamentos finais serão implementados dentro das respectivas
features, sem voltar ao pipeline de páginas legadas.

## Roteiro mínimo para a VM

1. Abrir `/app` e comparar a Dashboard com `/dashboard`.
2. Confirmar que relógio, topbar e badge Host/Gateway acompanham o backend.
3. Observar CPU, RAM, disco, tráfego e os quatro gráficos por alguns minutos.
4. Alternar entre Ao vivo, 15 minutos, 1 hora e um período personalizado;
   confirmar que cada troca faz somente uma consulta histórica.
5. Passar o mouse em diferentes posições horizontais dos gráficos e alternar
   cada série pelas legendas.
6. Conferir os seis serviços ativos e inativos, PID, CPU e memória.
7. Verificar conntrack, interface, IP, gateway e DNS nos dois modos.
8. Executar “Verificar agora” e abrir “Ver Updates”.
9. Alternar repetidamente entre Dashboard, Conexões e Interfaces e conferir o
   console e o uso de CPU.
10. Simular a perda do Manager/Net-Daemon e validar erro, reconexão e
    recuperação.
11. Abrir `/dashboard` e confirmar que o fallback continua funcional.

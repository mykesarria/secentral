# Migração nativa da tela Dashboard — 2026-07-28

## Escopo

Quinta promoção tela a tela do frontend: Dashboard saiu da geração literal e
passou a ser importada de `webui/src/features/dashboard`.

O fallback `/dashboard` permanece uma cópia byte a byte do HTML validado. Em
`/app`, o antigo relógio, SSE, quatro gráficos, renderização das métricas,
serviços e updates são retirados do runtime clássico.

## Resultado automatizado

| Verificação | Estado |
|---|---|
| sincronização: 8 telas legadas + 5 nativas | PASS |
| paridade do fallback, layout, overlays e telas legadas | PASS |
| preservação dos 89 IDs da página e 2 IDs do overlay | PASS |
| ausência de IDs estáticos duplicados na feature nativa | PASS |
| ausência de handlers HTML inline na Dashboard nativa | PASS |
| ausência do SSE, relógio, gráficos e updates clássicos no runtime | PASS |
| presença única da ponte temporária de Interfaces | PASS |
| CSS histórico pertencente à Dashboard fora do bundle clássico | PASS |
| TypeScript/Vue (`vue-tsc --noEmit`) | PASS |
| build Vite de produção | PASS |
| preview Vite: `/app/`, `/app/index.html`, `/app/dashboard`, `/app/connections`, `/app/dns` e asset JS | PASS — HTTP 200 |
| cópia incorporada do fallback igual à fonte | PASS — SHA-256 `03e053e011d5e774fa49bdc1b037bb7f10a018f454d0fedbee34fa7721cf14aa` |
| sintaxe do runtime JavaScript e scripts Bash | PASS |
| teste fail-fast/retries do instalador | PASS |
| suíte Go, race detector e vet | SKIP — toolchain Go indisponível no workspace |
| navegador headless e validação visual | NOT RUN — executável do navegador indisponível; reservada para a VM |
| métricas, APT e serviços Linux reais | NOT RUN — reservados para a VM |

## Responsabilidade da feature

- `DashboardView.vue`: composição declarativa dos cartões e IDs;
- `components/DashboardServicesCard.vue`: seis serviços e seus recursos;
- `components/DashboardUpdatesModal.vue`: lista de pacotes e fechamento;
- `useDashboard.ts`: estado, SSE, relógio, updates e integrações;
- `useDashboardCharts.ts`: criação e animação dos quatro gráficos;
- `dashboard.api.ts`: métricas e updates;
- `dashboard.utils.ts`: normalização e apresentação;
- `dashboard.css`: CSS histórico promovido e substituição dos estilos inline;
- `types.ts`: contratos.

## Preservação e isolamento

- os rótulos mudam entre Host e Gateway como antes;
- o timestamp SSE continua sincronizando o relógio da topbar;
- os gráficos mantêm quantidade de pontos, interpolação e suavização;
- CPU, temperatura, RAM, disco, uptime, conntrack e interface continuam reais;
- os seis serviços mantêm estado, PID, CPU e memória;
- a consulta APT automática e “Verificar agora” permanecem disponíveis;
- o modal de updates pertence à feature e não é duplicado nos overlays;
- animações dos gráficos param quando a guia está oculta;
- a Dashboard não altera o DOM nem o estado da tela nativa de Conexões;
- Interfaces recebe os cartões por uma ponte explícita e temporária;
- “Bloqueados hoje” e “Alertas IDS 24h” permanecem sem valor inventado porque
  ainda não existe contrato temporal confiável para esses agregados.

## Fronteira funcional registrada

As telas funcionais promovidas nesta etapa são Dashboard, Firewall, NAT,
Conexões e DNS. IDS/IPS, Blocklists, Interfaces, Rotas, DHCP, Configurações,
Logs e Usuários continuam como mockups ou implementações parciais. Elas não
devem ser tratadas como features concluídas só porque ainda são renderizadas
pelo pipeline legado.

## Roteiro mínimo para a VM

1. Comparar `/app` e `/dashboard` em largura desktop e móvel.
2. Conferir o relógio e a topbar durante operação e reconexão.
3. Validar os quatro gráficos e indicadores por alguns minutos.
4. Alternar Host/Gateway e conferir rótulos e interfaces WAN/LAN.
5. Parar e iniciar serviços para verificar pontos, pills e recursos.
6. Executar a consulta APT, abrir a lista e simular falha.
7. Alternar Dashboard, Conexões e Interfaces e conferir console/CPU.
8. Confirmar que existe apenas uma conexão SSE de métricas.
9. Abrir `/dashboard` e validar o fallback completo.

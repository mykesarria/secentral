# Arquitetura do frontend

## Estado atual

Todas as 13 telas que existem no painel histórico foram promovidas para
features Vue mantidas manualmente em `webui/src/features`. A aplicação `/app`
não contém mais páginas extraídas para `src/generated/pages`.

O arquivo `webui/legacy/dashboard.html` permanece somente como fixture histórico
de migração e paridade. Ele não é incorporado ao Manager, não possui rota de
produção e não deve ser usado como fallback operacional. O único painel
administrativo servido é a aplicação Vue em `/app`.

Segurança e Rede são telas exclusivas de `/app`. Elas não vieram como uma
página única do HTML histórico. A Central de Segurança usa uma fachada Vue que
preserva o Tetragon operacional existente, enquanto Rede substitui as antigas
páginas isoladas de Interfaces, Rotas e DHCP.

| Tela | Diretório Vue | Estado funcional |
|---|---|---|
| Dashboard | `features/dashboard` | operacional |
| Firewall | `features/firewall` | operacional |
| NAT | `features/nat` | operacional |
| Conexões | `features/connections` | operacional |
| DNS | `features/dns` | operacional |
| IDS/IPS | `features/ids-ips` | operacional; pendente de validação e polimento no modo Gateway |
| Blocklists IP | `features/blocklists` | operacional; subguia do Firewall |
| Rede | `features/network` | operacional; Interfaces, Rotas, DHCP multi-rede IPv4/IPv6, RA e dispositivos |
| Configurações | `features/settings` | backend/API concluído no código-fonte; pendente de validação final na VM |
| Auditoria | `features/logs` | operacional; trilha persistida, journal dos serviços e saúde em tempo real |
| Usuários | `features/settings` | operacional e integrado à aba Segurança de Configurações |
| Segurança | `features/security` | S5; S2 encapsula Tetragon, S3 agrega visão geral real, S4 integra Lynis e S5 integra chkrootkit |
| Tetragon | `features/tetragon` | observabilidade de runtime operacional, montada pela Central de Segurança |

Os diretórios antigos `features/interfaces`, `features/routes` e
`features/dhcp` permanecem apenas como fontes promovidas de paridade do fallback
histórico e são marcados como `embedded`. Eles não entram na composição nem na
sidebar de `/app`.

A antiga `features/users` não era importada pelo shell, pelas ferramentas de
paridade ou pelo build. A R12 a moveu para
`docs/archive/frontend/users-mockup`; o gerenciamento real permanece em
`features/settings`.

Esta promoção é uma mudança de ownership e organização. A Auditoria é uma
feature funcional com fontes reais; ela não transforma dados demonstrativos
das demais telas em dados reais nem declara prontas as telas parciais.
Os marcadores `data-feature-status="partial"` e
`data-feature-status="mockup"` tornam essa diferença verificável.

## Endereços

- `/`: login; uma sessão já autenticada e um login bem-sucedido seguem para
  `/app/`;
- `/app`: aplicação Vue principal, disponível somente com sessão autenticada;
- `/app/<rota>`: fallback de rota da SPA, respondido com status `200` após a
  validação da sessão;
- `/dashboard` e `/dashboard.html`: removidos da superfície web e respondidos
  com `404`.

Node.js e Vite são dependências de desenvolvimento e build. O resultado de
produção é incorporado ao `secentral-manager`.

## Fontes editáveis

```text
webui/
├── legacy/
│   ├── dashboard.html              # fixture histórico não servido
│   └── login.html                  # referência histórica não servida
├── src/
│   ├── app/                        # shell, navegação e registro assíncrono
│   ├── features/                   # todas as telas de /app
│   ├── shared/
│   │   ├── api/                    # transporte HTTP comum
│   │   ├── contracts/              # contratos entre features
│   │   └── ui/                     # comportamento visual compartilhado
│   └── main.ts                     # bootstrap
└── tools/
    ├── build/
    └── legacy/                     # migração/paridade do fixture histórico
```

Para alterar uma tela de `/app`, edite somente seu diretório em
`src/features`. O HTML em `legacy/` não é uma segunda interface: ele existe
apenas para preservar referências históricas usadas por ferramentas de
migração/paridade e nunca é copiado para uma rota servida pelo Manager.

## Artefatos gerados

Os caminhos abaixo são substituídos por `npm run sync:legacy` ou pelo build e
não devem ser editados manualmente:

| Caminho | Conteúdo |
|---|---|
| `src/generated/DashboardApp.vue` | composição de compatibilidade verificada, não usada pelo bootstrap de `/app` |
| `src/generated/layout` | sidebar, topbar e overlays compartilhados |
| `src/generated/styles/dashboard.css` | tokens e primitivas visuais históricas |
| `src/generated/pages` | deve permanecer vazio |
| `src/generated/parity-manifest.json` | hashes e ownership |
| `public/generated/theme-bootstrap.js` | bootstrap externo de tema/efeitos |
| `public/generated/security-onboarding.js` | compatibilidade do primeiro acesso para bundles antigos |
| `public/generated/security-onboarding.css` | aparência do primeiro acesso compatível com CSP estrita |
| `index.html` | documento Vite sem JavaScript inline |
| `cmd/manager/web/app` | bundle Vue de produção |

`cmd/manager/web/login.html`, `login.css`, `login-theme.js` e `login.js`
pertencem ao Manager e não são sobrescritos por `sync:legacy`. A página pública
segue os mesmos temas Fluent da aplicação e documenta a expiração por
inatividade. O sincronizador remove explicitamente
qualquer `cmd/manager/web/dashboard.html` ou
`public/generated/legacy-dashboard.js` residual para impedir a reintrodução do
painel antigo em uma build futura.

O runtime de `/app` é integralmente Vue. Não existe runtime de dashboard
clássico na sessão autenticada.

O controlador compartilhado `src/shared/auth/sessionActivity.ts` separa
atividade humana de polling. Ele envia heartbeats limitados ao Manager e só
permite refresh automático quando houve interação recente, evitando tanto o
logout de um operador ativo quanto sessões mantidas vivas pelos monitores.

## Composição e carregamento assíncrono

`src/app/AppShell.vue` é o ponto de composição da aplicação. Ele mantém apenas:

- sidebar e topbar;
- stream global de saúde/métricas;
- relógio sincronizado;
- metadados reais de versão, modo e sistema;
- overlays compartilhados;
- componente da tela atualmente selecionada.

`src/app/pageRegistry.ts` registra as onze telas principais com
`defineAsyncComponent` e imports dinâmicos. Dashboard, Firewall, NAT,
Conexões, DNS, IDS/IPS, Segurança, VPN, Rede, Configurações e Logs geram chunks
JavaScript e CSS independentes. Somente a tela ativa é montada; ao navegar,
a tela anterior é desmontada e encerra seus timers, observers e polling pelo
ciclo de vida Vue.

A entrada técnica continua usando o ID `tetragon` para preservar o hash base
`#/security`. O alias `#/tetragon` permanece aceito para compatibilidade e é normalizado para a rota canônica. As subguias da Central são estado local e mantêm a URL em `#/security`, como ocorre em Configurações. O componente assíncrono registrado continua sendo
`features/security/SecurityView.vue`, que monta `SecurityOverview` ou `TetragonView`
sem adicionar uma dependência de roteador.

A navegação usa hashes estáveis, como `#/firewall` e `#/system`, sem adicionar
uma dependência de roteador. Isso preserva o fallback SPA do Manager e permite
voltar/avançar no navegador.

O shell aplica `MotionConfig` com duração e curva globais, respeita
`prefers-reduced-motion` e usa uma transição curta de opacidade/posição entre
páginas. O objetivo é consistência e responsividade percebida, não redesenho.

O contrato visual em `src/app/theme-tokens.css` implementa `modern-dark`,
`modern-light` e `classic-dark`. Tema e nível de efeitos são preferências locais
independentes, aplicadas pelo bootstrap antes da primeira pintura. No modo
automático, o runtime respeita `prefers-reduced-motion` e
`prefers-reduced-transparency`; no modo reduzido, força superfícies sólidas,
remove luz responsiva ao ponteiro e desativa movimento. Mica permanece restrita
ao shell e às superfícies permanentes; Acrylic é usado somente em menus,
popovers, modais e demais superfícies transitórias.

`npm run check:chunks` falha se uma tela deixar de gerar chunk próprio, se um
chunk de tela for referenciado diretamente pelo HTML inicial ou se o entrypoint
ultrapassar 250 KB.

`AppSidebar.vue` é mantido em `src/app`, usa o registro de páginas e exibe
estados reais de nftables/Net-Daemon, Suricata e Unbound obtidos do stream de
métricas. Nenhum indicador nasce como online antes da confirmação do backend.
No desktop, a navegação inicia como rail de 68 px e pode expandir para 212 px;
a preferência é local ao navegador e o atalho `Ctrl+B`/`Cmd+B` não intercepta
campos editáveis. Em larguras de até 900 px, a mesma navegação se torna um
drawer modal com scrim, fechamento explícito e `Escape`. As entradas são
agrupadas em Operação, Proteção e Administração, mantendo `aria-current` e
nomes acessíveis quando os rótulos estão recolhidos. O perfil da sessão fica
fixado no rodapé da sidebar e concentra somente Configurações e encerramento da
sessão; a marca usa o PNG transparente sem moldura ou superfície adicional.

`AppTopbar.vue` apresenta o contexto textual da página sem repetir seu ícone. À
direita, a ordem é estável: tema, data/hora, identidade do sistema e saúde
operacional. A identidade consolida versão da aplicação, tipo de proteção,
hostname e sistema operacional, sem duplicar esses dados na sidebar. Os
popovers de sistema e saúde são mutuamente exclusivos, fecham por clique externo
ou `Escape` e não inventam estado: Telemetria, Manager, Net-Daemon, Firewall,
DNS e IDS/IPS derivam do runtime global.

## Organização de uma feature

Uma feature pode usar os arquivos abaixo conforme sua complexidade:

```text
src/features/<domínio>/
├── <Nome>View.vue       # marcação e bindings
├── use<Nome>.ts         # estado e ciclo de vida
├── <domínio>.api.ts     # transporte e erros HTTP
├── <domínio>.utils.ts   # normalização e apresentação
├── <domínio>.mock.ts    # somente amostras declaradamente fictícias
├── types.ts             # contratos do domínio
└── <domínio>.css        # estilos da tela
```

Arquivos não devem ser criados apenas para preencher essa lista. Blocklists,
Configurações e Rede separam a API porque já falam com o Manager.

## Contratos entre telas e shell

O shell é proprietário do único stream global de métricas e publica contratos
pequenos em `src/shared/contracts/dashboard.ts`:

- `secentral:dashboard-interfaces`: snapshot compatível de interfaces;
- `secentral:dashboard-system`: hostname, sistema operacional e kernel.

A Dashboard consome o mesmo estado reativo do shell para seus cards e gráficos;
ela não abre um segundo SSE nem escreve status, versão ou modo diretamente no
DOM. Dessa forma, sair do Dashboard não interrompe o relógio, a saúde dos
serviços ou os indicadores laterais.

## Ownership dos overlays

Os modais funcionais de Firewall, NAT e Dashboard pertencem às respectivas
features. O sincronizador os remove de `LegacyOverlays.vue` para impedir IDs
duplicados em `/app`. O conteúdo equivalente que ainda existir no fixture
histórico não é servido nem executado.

Features nativas exibem seus próprios estados de erro e notificações. O helper
`src/shared/ui/useTransientToast.ts` atende as novas telas sem reintroduzir
estado global.

## Controles Vue compartilhados

`src/shared/ui` contém controles de interação reutilizáveis, sem impor uma
identidade visual global às páginas:

| Arquivo | Responsabilidade |
|---|---|
| `UiSelect.vue` | lista expansível tematizada e operável por teclado |
| `UiDateTimePicker.vue` | calendário, digitação e horário com segundos |
| `UiConfirmDialog.vue` | confirmação elevada com foco, Escape e tema SECENTRAL |
| `useConfirmDialog.ts` | contrato assíncrono reutilizável para confirmações |
| `floating.ts` | posicionamento adaptativo dos painéis elevados |
| `select.ts` | contratos de valor e opção |

`UiSelect` atende Conexões, Firewall, NAT, DNS, IDS/IPS, Rede, Logs,
Configurações e Tetragon. O seletor preserva o valor tipado de cada feature; seu
painel é teleportado para o `body` apenas para evitar recorte por `overflow`.
`UiDateTimePicker` continua restrito ao período personalizado de Conexões.

Firewall, NAT, DNS e Blocklists usam `UiConfirmDialog` em vez de
`window.confirm`. O cadastro de Blocklists IP, que antes encadeava quatro
`window.prompt`, agora é um formulário fixo em IP/CIDR dentro do Firewall.
Nenhum componente
altera dimensões de cards ou aplica uma identidade visual global: a mudança é
restrita à superfície interativa.

## Garantia de paridade

`npm run check:parity` interrompe o build se houver mistura de ownership ou
regressão estrutural. A verificação cobre:

- hashes e estrutura dos fixtures históricos usados pela migração;
- ausência de artefatos legados na superfície incorporada do Manager;
- `<head>`, sidebar, topbar e overlays;
- diretório `src/generated/pages` obrigatoriamente vazio;
- 13 telas históricas promovidas e duas telas nativas exclusivas no manifesto;
- raiz `page-<nome>` de cada tela;
- preservação de todos os IDs estáticos do HTML histórico;
- ausência de IDs estáticos duplicados;
- ausência de handlers HTML inline nas features;
- regras CSS históricas selecionadas;
- ausência dos trechos JavaScript clássicos promovidos;
- marcadores explícitos de telas parciais e mockups;
- ausência de chamadas a serviços inexistentes nos mockups;
- ausência de `<select>`, pickers nativos, `<dialog>`, popovers HTML e
  `alert`/`confirm`/`prompt` em todas as features Vue;
- posição de Rede/Tetragon e ausência de ambas no fixture histórico;
- ausência de runtime clássico servido em produção;
- composição histórica usada pela paridade e hashes do manifesto.

O SHA-256 do fixture histórico validado permanece:

```text
129575516b1b088d6a36b6b31ef1aee35a30e0cca70a899673708c248bb0244f
```


## Integridade do grafo de assets incorporados

`npm run check:asset-graph` percorre todos os módulos JavaScript incorporados em
`cmd/manager/web/app/assets` e confirma que cada import relativo aponta para um
arquivo existente. O mesmo contrato é testado por Go em
`cmd/manager/asset_graph_test.go`, portanto a compilação executada pelo
instalador falha antes da instalação quando um chunk estiver ausente.

Recursos inexistentes em `/app/assets`, `/app/vendor` ou `/app/generated`
retornam HTTP 404. Eles nunca recebem o `index.html` do fallback SPA, evitando o
erro enganoso de módulo JavaScript servido como `text/html`.

## Desenvolvimento

Com o Manager em `127.0.0.1:1699`:

```bash
cd webui
npm ci
npm run dev
```

Validação sem iniciar o servidor:

```bash
npm run typecheck
npm run build
```

Build pelo repositório:

```bash
make frontend
make build-all
```

O Vite grava em `cmd/manager/web/app`. A limpeza do build aceita somente esse
caminho exato.

## Regra para patches futuros

Depois desta promoção total:

1. edite a tela diretamente em `src/features/<domínio>`;
2. trate `legacy/dashboard.html` apenas como fixture histórico de paridade;
3. não recrie `dashboard.html` nem `legacy-dashboard.js` em caminhos servidos;
4. não recrie páginas em `src/generated/pages`;
5. preserve o status `mockup` ou `partial` até o backend real existir;
6. execute `npm run typecheck`, `npm run build` e
   `python3 scripts/check-auth-panel-hardening.py`;
7. valide `/app` autenticado e confirme `404` em `/dashboard` e
   `/dashboard.html` na VM;
8. atualize a documentação da feature.

Uma tela deixa de ser mockup apenas quando contratos reais, estados de
carregamento/erro, permissões, ações e testes correspondentes estiverem
implementados.

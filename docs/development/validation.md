# Política de validação de patches

Nenhum patch destinado à instalação deve ser classificado como validado apenas por revisão estática.

## Níveis

### 1. Validação estática

- `gofmt`;
- análise sintática de Go, JavaScript e Bash;
- type-check dos componentes Vue;
- paridade entre o fallback, as 13 telas Vue promovidas, a composição completa
  e as cópias incorporadas;
- `webui/src/generated/pages` vazio e manifesto com zero páginas legadas;
- presença do mockup Tetragon somente na composição Vue e ausência no fallback;
- `git diff --check`;
- revisão de migrações e permissões.

### 2. Testes automatizados

- `go test -race ./...`;
- `go vet ./...`;
- parsing DNS, protobuf dnstap e Frame Streams;
- retry de fonte de blocklist, cache validado por fonte, fallback
  last-known-good e falha segura quando não existe cache;
- índice por cliente/IP, TTL e IP compartilhado;
- classificação Host/Gateway e NAT;
- parsing de `/proc/net/*` para processos;
- migração e persistência SQLite.

### 3. Interface

- `npm run check:parity`;
- `npm run check:functional-contracts`, validando contratos de botões, estados,
  lifecycle, rotas, CSV e correspondência fonte/bundle;
- `npm run test:behavior`, montando os assets compilados em Chromium e simulando
  cliques, entradas, respostas HTTP, sucesso, erro e desmontagem;
- `npm run typecheck`;
- build Vite de produção;
- `npm run check:chunks`, com dez chunks de tela e entrypoint abaixo de 250 KB;
- ausência dos controladores clássicos das 13 telas no JavaScript de `/app`,
  sem duplicação dos modais promovidos;
- ausência do CSS clássico exclusivo de Dashboard e Conexões no bundle de
  compatibilidade;
- presença das 13 implementações Vue nativas, preservação dos IDs históricos e
  ausência de handlers inline nelas;
- marcadores `partial`/`mockup` coerentes e mockups sem chamadas para serviços
  inexistentes;
- Tetragon imediatamente depois de IDS/IPS, sem requisições de API, sem estado
  de serviço falso e com todos os eventos identificados como demonstração;
- teste das rotas `/dashboard` e `/app`, incluindo fallback sem `301`, login
  direcionado a `/app/` e `/dashboard` acessível somente de forma explícita;
- teste visual em larguras desktop e móvel;
- estados de carregamento, erro e repetição de ações;
- Dashboard: um único SSE, quatro gráficos, relógio sincronizado, serviços,
  updates, modo Host/Gateway e contratos de evento para Interfaces e
  Configurações sem escrever no estado dessas features;
- Dashboard: cores distintas nas seis legendas, estados ativo/inativo/indefinido
  dos serviços, alinhamento das grades e animação durante verificação forçada;
- Dashboard: tooltips acessíveis por proximidade em todos os gráficos de linha
  e alternância independente das séries de Tráfego, I/O e
  Bloqueados × Permitidos pelas legendas;
- Dashboard: seletor global no topo, Ao vivo como padrão, períodos históricos
  com uma consulta por mudança, 60 intervalos agregados, lacunas explícitas,
  totais de tráfego e DNS, médias de uso e período personalizado com os
  controles tematizados;
- Dashboard: gráfico DNS/RPZ alimentado pelos contadores reais do Unbound, sem
  somar pacotes de firewall ou alertas IDS a consultas DNS;
- DNS: status Start/Stop, atualização de 15 s, upstream DoT, cache, overrides e
  blocklists filtradas sem dependência do estado global legado;
- DNS: nome obrigatório para fonte personalizada, URL HTTPS tematizada,
  atualização agregada serializada e causa do erro persistente na tela;
- todas as features Vue sem `<select>`, pickers nativos de data/hora,
  `<dialog>`, popovers HTML ou chamadas a `alert`/`confirm`/`prompt`;
- seletores de Conexões, Firewall, NAT, DNS, IDS/IPS, Logs, Configurações e
  Tetragon com o tema do SECENTRAL;
- confirmações de Firewall, NAT, DNS e Blocklists e cadastro de Blocklists sem
  janelas nativas do navegador;
- Blocklists IP dentro da tela Firewall, sem entrada própria na barra lateral,
  consultando somente `category=ip` e sem estatísticas demonstrativas;
- listas de Conexões operáveis por mouse, Enter, Espaço, setas, Home, End,
  Escape e Tab;
- período personalizado de Conexões com digitação
  `dd/mm/aaaa hh:mm:ss`, calendário, horário, cancelar e aplicar;
- gráficos de linhas de protocolo e direção em Conexões com a mesma
  interpolação do Dashboard, janela móvel de 60 segundos, renderização de
  125 ms e polling de conntrack preservado em 3 s;
- quatro cartões analíticos na ordem Transporte, Direção, Serviços de rede e Top
  Conexões, responsivos em grades de quatro, duas e uma coluna;
- gráficos de Transporte e Direção com tooltip por proximidade e cada série
  ocultável/restaurável pela própria legenda, inclusive após reconstruir o
  gráfico ao trocar o período;
- tooltips de séries do Dashboard e de Conexões com marcadores circulares de
  7 px, coerentes com as legendas;
- legenda da rosca de Serviços de rede limitada à largura do próprio conteúdo, com
  valores alinhados à direita em uma coluna, gráfico ocupando o espaço restante
  à esquerda/centro e fatias ocultáveis/restauráveis;
- filtros e ações de Conexões na mesma faixa quando houver espaço, com quebra
  responsiva em duas colunas e sem overflow do botão Exportar CSV;
- rosca de Serviços de rede coerente com a seleção atual e Top Conexões
  agrupado por domínio, com fallback para IP e cinco itens por subpágina;
- períodos históricos de Conexões agregados no servidor, com intervalos vazios
  preenchidos e busca/filtros refletidos nos dois gráficos, na rosca, nas
  legendas e no ranking;
- tabela de Conexões paginada em 50, 100, 250 ou 500 registros, com primeira,
  anterior, páginas numeradas, próxima e última página, sem usar o tamanho da
  página como corte do resultado;
- eventos DNS paginados em 10, 20 ou 50 registros depois da busca e do filtro,
  com primeira, anterior, próxima e última página;
- painéis reposicionados ao rolar ou redimensionar e abertos acima quando não
  houver espaço suficiente abaixo;
- comportamento equivalente nos modos Host e Gateway.

### 4. Integração Linux

- Unbound real com `CLIENT_RESPONSE` dnstap;
- consulta A/AAAA/CNAME;
- cache DNS vazio, sem 502, enquanto o Unbound estiver inativo;
- conntrack IPv4/IPv6;
- criação e edição de regras `any`, `ipv4` e `ipv6`, incluindo rejeição de
  origem/destino com famílias divergentes;
- regra ICMP dual-stack compilada como protocolo 1 no IPv4 e 58 no IPv6;
- conjuntos nftables `blocklist_ipv4` e `blocklist_ipv6`, com bloqueio de
  origem/saída/forward na família correspondente;
- bloqueio rápido de uma conexão IPv6 por IP e por fluxo;
- banco migrado preserva regras personalizadas anteriores como `ipv4` e promove
  apenas as regras estruturais e os defaults de gerenciamento aplicáveis para `any`;
- totais TCP/UDP coerentes entre Dashboard e Conexões, incluindo estados TCP
  diferentes de `ESTABLISHED`;
- linha temporal histórica contabiliza todas as linhas do período mesmo quando
  a tabela atinge seu limite de apresentação de 10.000 registros;
- Top Conexões contabiliza todo o período filtrado, inclusive acima do limite
  de apresentação da tabela, e ordena quantidade antes de tráfego;
- índice SQLite da última observação é criado também em bancos migrados;
- estados históricos representam o último estado observado do fluxo, sem serem
  apresentados como telemetria completa de transições;
- ativação de uma nova lista grande recalibra o canário; crescimento de mais de
  300% com a mesma assinatura de política continua bloqueado;
- Host com processo/PID;
- Gateway com dois clientes e o mesmo IP remoto;
- DNAT e port forwarding;
- reinício dos serviços e permissões dos sockets.

### Instalador

- uma falha em `go mod download`, `go mod verify`, `go test` ou em qualquer um
  dos dois builds encerra a instalação antes de alterar serviços;
- o teste automatizado do instalador simula `go test` com falha e confirma que
  nenhum `go build` posterior é executado;
- a prontidão do Unbound, a resposta local e a resolução pelo upstream exibem
  cada tentativa e possuem limites explícitos;
- tentativas esgotadas são registradas como erro de validação e resultam em
  código de saída diferente de zero.

## Comando principal

```bash
./scripts/verify.sh
```

Para incluir o teste do Unbound real:

```bash
./scripts/verify.sh --unbound
```

Para incluir o verificador funcional do frontend em Chromium:

```bash
./scripts/verify.sh --frontend-behavior
```

Para validar apenas a interface durante o desenvolvimento:

```bash
cd webui
npm ci
npm run typecheck
npm run build
npm run check:chunks
npm run test:behavior
```

Os arquivos em `webui/src/generated`, `webui/public/generated` e
`cmd/manager/web` não devem ser corrigidos manualmente para fazer um teste
passar. A fonte e o fluxo de geração devem ser corrigidos.

## Estado de entrega

O relatório da entrega deve distinguir:

- `PASS`: teste executado e aprovado;
- `FAIL`: teste executado e reprovado;
- `SKIP`: dependência ausente;
- `NOT RUN`: ambiente incompatível.

Um item `SKIP` ou `NOT RUN` nunca deve ser descrito como aprovado.

# SECENTRAL — fechamento técnico das Fases 1–6

Data: 2026-08-08

## Escopo e critério de fechamento

Este relatório registra uma segunda bateria independente sobre a árvore acumulada da Fase 6. Aqui, **fechamento técnico** significa: todas as verificações que podem ser executadas neste ambiente sem depender de uma VM SECENTRAL real, de navegação funcional no navegador ou de uma topologia Gateway física foram executadas e estão verdes.

O fechamento **não substitui** os testes finais no Debian 13/Go 1.26.5 nem os futuros testes Gateway WAN/LAN.

Referências:

- BASE estável: `secentral-dev-0-1-0-04-08-26-001.tar(3).xz`
- SHA-256 BASE: `40c6748b021508190e90623415f4304ef8f1589a6c97c9c8008e9129317bd6a5`
- entrada desta auditoria: `secentral-dev-0-1-0-ipc-security-phase6.tar.xz`
- SHA-256 Fase 6: `726846b944e9352d21e667d7fbf6b8929f1b26f7acee26cf93530774663de719`

## Achados da segunda bateria e correções aplicadas

A auditoria encontrou três regressões nos **mecanismos de validação**, não no runtime do produto:

1. `make check-fix-scope` ainda executava o guardião histórico da Fase 1. Como a árvore acumulada mudou legitimamente nas Fases 2–6, o alvo falhava por definição e inutilizava os alvos de comportamento frontend que dependiam dele.
2. `scripts/verify.sh --frontend-behavior` ainda executava `check-r12.5-fix-scope.py`, outro snapshot histórico incompatível com a árvore atual.
3. `webui/tools/design/check-theme-system.mjs` exigia `btn btn-primary` no filtro de Conexões, contrariando a restauração deliberada da BASE, cujo botão correto é `class="btn"`. Como `npm run build` e `npm run typecheck` executam esse checker, um build frontend limpo poderia falhar embora a interface estivesse correta.

Correções:

- criado `docs/reference/contracts/phases1-6-stable-behavior.json`;
- criado `scripts/check-phases1-6-closure.py`;
- `check-fix-scope` agora valida o contrato cumulativo Fases 1–6;
- o guardião original da Fase 1 foi preservado em `make check-connections-phase1-scope` apenas para reprodução histórica;
- `verify.sh` usa o fechamento cumulativo e executa `make check-contracts` antes e depois do build frontend, incluindo Settings, Conexões, IDS/IPS, Firewall/NAT, IPC, preservação e fechamento cumulativo;
- o checker de tema passou a exigir o marcador exato da BASE para o filtro de Conexões.

Nenhum arquivo de runtime Go/Vue do produto precisou ser alterado nesta auditoria. As correções ficaram em validação/contratos/documentação.

## Compatibilidade independente com a BASE anterior à Config

A segunda bateria não se limitou aos checkers criados nas fases posteriores.

### APIs

A BASE possuía 63 rotas API registradas no Manager.

- 59 continuam presentes com o mesmo método e caminho.
- 4 rotas antigas foram substituídas deliberadamente pelo controlador canônico de serviços:
  - `POST /api/dns/start` → Unbound via `/api/system/services/{id}/{action}`;
  - `POST /api/dns/stop` → idem;
  - `POST /api/ids/start` → Suricata via controlador canônico;
  - `POST /api/ids/stop` → idem.
- `GET /api/config` e `POST /api/config` continuam no backend por compatibilidade.
- o frontend nativo usa a API Settings mais rica para Config; atualização forçada de pacotes migrou de `GET ...?force=true` para `POST /api/system/updates/check`.

### Superfície funcional frontend pré-Config

Foram extraídas da BASE as funções TypeScript exportadas das áreas:

`dashboard`, `firewall`, `nat`, `connections`, `dns`, `ids-ips`, `network`, `logs` e `tetragon`.

Total da BASE: **129 funções exportadas**.

Resultado na árvore atual: **zero funções da BASE ausentes**. Há apenas adições legítimas, como status de runtime do Firewall e helper de identidade de Conexões.

As nove páginas funcionais pré-Config permanecem no registro nativo e carregadas de forma assíncrona.

### Conexões

O CSS de Conexões permanece byte a byte igual ao da BASE estável:

`f1b58a2e97558721fad19608b1009331c4c0d2646089321222a2ad603fb4cac4`

O botão de aplicar filtro também permanece com o estilo BASE deliberadamente restaurado.

## Resultado por fase

### Fase 1 — Conexões

**Fechada tecnicamente neste ambiente.**

Verificados: fluxo ao vivo/histórico, separação IP/identidade, DNS/domain, hostname, processo/PID, IPv4/IPv6, paginação, filtros, CSV BASE-first, polling/lifecycle, proteção contra relabel histórico, PTR e contrato compilado. O contrato cumulativo também prova continuidade da superfície frontend da BASE.

### Fase 2 — cadeia que alimenta Conexões

**Fechada tecnicamente neste ambiente.**

Verificados: persistência independente de domínio/hostname, diagnóstico DNS em histórico, identidade PTR/DHCP, fallback last-known-good, Network/DHCP, processo/PID assíncrono e contratos de conntrack/identidade. `internal/dnsobserver` e `internal/networking` passaram também por testes Go reais e race detector na cópia isolada compatível com o Go deste runner.

### Fase 3 — Suricata / IDS-IPS

**Fechada tecnicamente neste ambiente.**

Verificados: controle canônico do serviço, configuração/ruleset estritos, staging/rollback, NFQUEUE, EVE/capture stats, regra canário DoT, porta 853, feed degradado, last-known-good, catálogo de fontes e warnings por fonte. `internal/suricata` passou testes Go reais e race detector na cópia isolada.

O teste físico anterior do usuário em rede sem inspeção TLS confirmou alertas, mas essa evidência não é necessária para considerar o gate estático/dinâmico local verde.

### Fase 4 — Firewall + nftables + NAT

**Fechada tecnicamente para o escopo verificável sem topologia Gateway.**

Verificados: desired/applied state, assinatura de sincronização, rollback, safe mode, dual-stack de filtro/sets, NAT IPv4, DNAT + autorização pós-DNAT, blocklists, NFQUEUE, integração Suricata e semântica Host/Gateway. O ajuste posterior da Fase 6 também foi confirmado: `def-ssh` e `def-web` são política ordinária do operador; somente `system_match` torna uma regra estrutural imutável.

A prova física de masquerade/port-forward WAN↔LAN continua deliberadamente pendente para o futuro laboratório Gateway.

### Fase 5 — Config

**Fechada tecnicamente neste ambiente após 5.1 e 5.2.**

Verificados: estado canônico Host/Gateway e interfaces, serviços especializados, hostname/timezone, retenção, usuários/sessão, backup/restauração, manutenção e reconciliador canônico de Firewall. O bundle Settings embarcado é analisado como ES module e não contém mais a sintaxe inválida encontrada na 5.2.

### Fase 6 — IPC / Manager / Net-Daemon / segurança

**Fechada tecnicamente para tudo que pode ser comprovado neste ambiente.**

Verificados: `SO_PEERCRED`, permissões do socket, framing um-documento-por-conexão, limites, JSON estrito, correlação de request/response ID, deadlines cliente/daemon, cancelamento, logging privilegiado sem payload, allowlist de serviços, controladores especializados e rollback/error paths.

Também foi confirmada a política de Firewall solicitada: o operador mantém controle de `def-ssh`/`def-web`; somente loopback e established/related usam `system_match` estrutural.

## Bateria executada

Passaram na árvore acumulada:

- `make format-check`;
- `make check-contracts`;
- `make docs-check`;
- `make frontend-assets-check`;
- `make check-fix-scope` com o novo fechamento cumulativo;
- checker do sistema de tema;
- runtime browser local-only;
- paridade legado/nativo;
- code splitting assíncrono;
- contratos funcionais frontend: **13/13**;
- identidade de Conexões no fonte e no bundle compilado;
- asset graph completo;
- sintaxe dos **21 módulos JavaScript embarcados**;
- sintaxe de todos os scripts shell do instalador/scripts;
- sintaxe de **13 arquivos Python**;
- sintaxe de **15 módulos `.mjs`**;
- transpile/sintaxe de **61 arquivos TypeScript** e dos scripts de **33 arquivos Vue**.

Inventário de contratos atual:

- 88 rotas backend;
- 83 APIs;
- 71 chamadas frontend conferidas contra backend;
- 19 contratos Settings/RBAC;
- 35 ações IPC Manager↔Net-Daemon.

### Testes Go adicionais possíveis neste runner

O módulo principal requer Go ≥1.25 e o runner possui Go 1.23.2 sem acesso para obter toolchain/dependências. Portanto **não foi executado `go test ./...` do módulo principal**.

Como segunda evidência dinâmica, foi criada uma cópia isolada apenas para pacotes que podem ser exercitados com a biblioteca disponível. O código dos pacotes foi copiado sem alterações; para `internal/ipc` somente a dependência externa `google/uuid` foi substituída no harness por um stub local de `NewString`, sem modificar o código IPC sob teste.

Passaram, normal e com `-race`:

- `internal/model`;
- `internal/dnsobserver`;
- `internal/networking`;
- `internal/template`;
- `internal/suricata`;
- `internal/ipc`.

A suíte Go completa continua sendo um gate da VM Debian 13, onde o usuário já dispõe de Go 1.26.5.

## Limitação do navegador deste ambiente

`webui/tools/behavior/run-suite.mjs` passou todas as etapas estáticas e tentou iniciar o estágio de navegador. O Chrome/Chromium instalado é impedido por política organizacional de navegar para `127.0.0.1`, resultando em `chrome-error://chromewebdata/`. O estágio foi corretamente marcado como **SKIP**, não FAIL.

Por isso o smoke test visual/funcional real permanece para a VM.

## Estado final

Após esta segunda bateria, não ficou nenhuma falha técnica conhecida das Fases 1–6 que possa ser reproduzida ou validada apenas com os recursos deste ambiente.

Pendências para fechar operacionalmente na VM:

1. `go test ./...`/build do pacote final com Go 1.26.5 durante o instalador;
2. smoke test das telas pré-Config + Config no navegador real;
3. ações reais da Fase 6 Manager↔Net-Daemon, incluindo journal de auditoria e regras estruturais/editáveis;
4. posteriormente, em laboratório separado, os testes Gateway WAN/LAN da Fase 4.

As fases posteriores de instalação/recuperação, restauração do tema BASE como padrão e revisão transversal final não fazem parte deste fechamento Fases 1–6.

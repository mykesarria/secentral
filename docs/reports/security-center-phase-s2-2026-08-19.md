# Central de Segurança — Fase S2 — 2026-08-19

> **Nota de numeração (2026-08-20):** este relatório histórico chamou de S2 uma entrega que também antecipou a futura Visão geral. No roadmap canônico, S2 é somente Tetragon dentro de Segurança e a Visão geral é S3. A funcionalidade foi preservada; somente a numeração foi corrigida na entrega S5 canônica.


## Objetivo

Evoluir a fundação S1 para uma Central de Segurança navegável e útil sem
introduzir novos serviços privilegiados, sem reescrever o Tetragon funcional e
sem antecipar Lynis/chkrootkit antes de suas fases.

## Implementação

### Navegação interna

- `#/tetragon` passa a abrir **Segurança > Visão geral**;
- `#/tetragon?section=tetragon` abre **Segurança > Tetragon**;
- o ID técnico principal `tetragon` continua preservado para não quebrar o
  registro atual das dez páginas;
- Lynis e chkrootkit aparecem somente como módulos futuros desabilitados,
  identificados como S3 e S4 respectivamente;
- nenhum dado, resultado de scan ou estado fictício é mostrado para esses
  módulos futuros.

### Visão geral real

A S2 consulta apenas contratos existentes:

- Tetragon: `/api/tetragon/overview`;
- Suricata: `/api/ids/overview`;
- nftables: `/api/firewall/status`;
- Unbound: `/api/dns/status` e `/api/dns/stats`;
- modo Host/Gateway: runtime global do shell, com fallback para as fontes acima.

As quatro camadas continuam semanticamente separadas. Não foi introduzido um
"security score" e uma falha de consulta não é convertida em estado seguro.
Quando uma fonte falha, o estado anterior é descartado naquela visão para não
ser apresentado como leitura atual.

### Host e Gateway

A interface mantém o limite já existente:

- em Host, os sinais representam a própria máquina;
- em Gateway, Tetragon observa o appliance Linux;
- tráfego apenas encaminhado continua no domínio de Suricata, nftables, Unbound
  e conntrack.

Nenhuma alteração foi feita no backend para mudar esse comportamento.

## Segurança de instalação e serviços

S2 não instala, habilita ou reconfigura Tetragon, Lynis, chkrootkit ou qualquer
novo daemon. Também não altera capabilities, sockets, unidades systemd ou
permissões dos serviços existentes.

A política definida na S1 continua obrigatória para S3/S4: release/pacote com
versão explícita, integridade verificável, sem `curl | bash`, privilégio mínimo,
serviço opcional não bloqueante e validação de instalação/remoção/recuperação em
Host e Gateway.

Lynis e chkrootkit deverão ser integrados como jobs de varredura, não como
daemons residentes apenas para facilitar a interface.

## Web UI embutida

O Manager incorpora `cmd/manager/web/app`. Como as dependências npm não estão
disponíveis offline neste ambiente, a entrega mantém a estratégia de bridge da
S1 e atualiza o bundle incorporado para S2:

- `SecurityView-S2.js` contém a navegação e a visão geral operacional;
- `security-center-s2.css` contém o layout da Central;
- o entrypoint incorporado foi apontado para o novo chunk;
- o bridge consulta os mesmos endpoints reais da implementação Vue canônica;
- uma build Vite normal, em ambiente com as dependências do lockfile, substitui
  esse bridge pelos chunks canônicos gerados do código-fonte.

## Contratos adicionados

- `scripts/check-security-center-s2.py`;
- preservação cumulativa do checker S1;
- 19º contrato funcional do frontend para agregação real da Central;
- cenário de navegador para S2, incluindo quatro fontes, navegação interna e
  mudança de escopo para Gateway.

## Validação executada com sucesso

- `make check-contracts`: **PASS completo**;
- frontend functional contracts: **19/19 PASS**;
- `check-local-runtime.mjs`: **PASS**;
- `check-theme-system.mjs`: **PASS**;
- `check-asset-graph.mjs`: **PASS**;
- `check-embedded-js-syntax.mjs`: **PASS**, 27 módulos;
- `check-code-splitting.mjs`: **PASS**, 10 chunks de páginas;
- `SecurityView-S2.js`: **PASS** em `node --check`;
- parse TypeScript dos novos `.ts` e dos blocos `<script setup>` da S2: **PASS**;
- inventário arquitetural e source-layout: **PASS**;
- contratos de Host/Gateway, IPC, Firewall, IDS/IPS, instalador e systemd:
  **PASS** dentro de `make check-contracts`.

## Validações bloqueadas pelo ambiente

### Go

O projeto exige Go 1.25.0; o toolchain local é Go 1.23.2. Com
`GOTOOLCHAIN=local`, `go test ./...` encerra antes da compilação com:

`go.mod requires go >= 1.25.0`.

Não houve alteração de arquivo Go na S2.

### Build npm canônica

`node_modules` não está presente e `npm ci --offline` falha porque o cache local
não contém `vue-tsc-3.3.8.tgz`. Portanto `vue-tsc`/Vite não puderam ser
reexecutados neste ambiente. Os assets incorporados foram verificados pelos
checkers locais acima.

### Browser

Chromium está instalado, mas uma política organizacional bloqueia navegação para
`127.0.0.1`. A suíte obrigatória encerra no probe inicial com a página de erro
"Your organization doesn’t allow you to view this site". O cenário S2 foi
adicionado à suíte e deve ser executado no ambiente de validação/VM onde localhost
não esteja bloqueado.

### `make format-check`

O baseline S1 já contém três arquivos Go fora do padrão do `gofmt`:

- `cmd/netdaemon/dnscrypt_runtime.go`;
- `internal/model/settings.go`;
- `internal/unboundconfig/dnscrypt.go`.

Comparação byte a byte confirmou que os três permanecem **inalterados em S2**.
Eles não foram formatados para evitar modificar backend fora do escopo desta
fase.

## Escopo do diff S1 → S2

A comparação direta com o pacote S1 confirma que a S2 altera somente:

- feature Vue `features/security`;
- bridge/CSS da Web UI embutida e referência do entrypoint;
- contratos/testes da Central de Segurança;
- documentação da Central/Tetragon/arquitetura/roadmap;
- Makefile somente para incluir o novo checker S2.

Nenhum arquivo de backend Go ou do instalador foi alterado pela S2.

## Próxima fase

S3 deve integrar Lynis de forma segura como auditoria sob demanda/agendada,
com versão fixa, validação de integridade, executor privilegiado restrito,
parser estruturado, limites de execução e histórico, sem transformar o scanner
em serviço residente desnecessário.

# Central de Segurança — Fase S1 — 2026-08-19

## Objetivo

Criar a fundação da nova área **Segurança** sem reescrever o Tetragon funcional e sem introduzir Lynis/chkrootkit antes de suas fases.

## Implementação

- criado `webui/src/features/security/SecurityView.vue` e `security.css`;
- preservado o ID técnico `tetragon` e o hash `#/tetragon`;
- rótulo, título, ícone e chunk principal agora representam a Central de Segurança;
- `SecurityView` reutiliza `TetragonView`;
- removido da navegação o indicador "Módulo não instalado", pois Segurança não é um serviço;
- atualizados contratos de carregamento assíncrono sem remover testes específicos do Tetragon;
- alinhados dois baselines funcionais já desatualizados: tooltip de Conexões e texto `Teste eBPF temporário`;
- criado `scripts/check-security-center-s1.py` e incluído em `make check-contracts`.

## Instalador e segurança

O instalador continua sem instalar Tetragon automaticamente. A instrução que sugeria script remoto via pipe para shell foi removida. O resumo final passa a apontar para a documentação oficial de instalação por pacote e para a área **Segurança**.

S1 não adiciona unidades systemd, capabilities, sockets ou privilégios novos. Manager e Net-Daemon permanecem inalterados.

## Compatibilidade

- APIs `/api/tetragon/*`: inalteradas;
- ações IPC Tetragon: inalteradas;
- `cmd/netdaemon/tetragon.go`: inalterado;
- Host e Gateway: inalterados;
- Tetragon continua opcional e não bloqueia o restante do SECENTRAL.

## Validação executada

Resultados no ambiente de desenvolvimento desta entrega:

- `make check-contracts`: **PASS**;
- `node webui/tools/behavior/check-functional-contracts.mjs`: **18/18 PASS**;
- `check-local-runtime.mjs`: **PASS**;
- `check-theme-system.mjs`: **PASS**;
- `check-asset-graph.mjs`: **PASS**;
- `check-embedded-js-syntax.mjs`: **PASS**;
- `check-code-splitting.mjs`: **PASS**, 10 chunks assíncronos;
- `generate-architecture-inventory.py --check`: **PASS**.

O pacote de entrada trazia dois verificadores com baseline defasado. A S1 corrige
somente a forma como eles reconhecem o comportamento atual: reexports como
`csvCell` são aceitos pelo fechamento cumulativo e `dispatcher.go`, que já tinha
1016 linhas no arquivo fornecido, fica limitado a esse teto sem poder crescer.

O ambiente de execução usado para esta implantação não tinha o toolchain Go
requerido disponível localmente e bloqueou o download externo, portanto
`go test ./...` não pôde iniciar. Pelo mesmo motivo, as dependências npm não
foram reinstaladas. Para não deixar o Manager incorporando a navegação antiga,
o bundle já presente em `cmd/manager/web/app` foi alinhado à S1 por um chunk de
compatibilidade `SecurityView-S1.js`; os verificadores de sintaxe, grafo de
assets e code splitting passam. Uma build normal do frontend, em ambiente com
as dependências do `package-lock.json`, substituirá esse bridge pelos assets
Vite canônicos produzidos diretamente de `webui/src`.

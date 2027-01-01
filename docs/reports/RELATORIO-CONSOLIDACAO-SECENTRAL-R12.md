# SECENTRAL R12 — consolidação conservadora do código

Data: 6 de agosto de 2026  
Base: SECENTRAL R11 — rotas canônicas e consulta de atualizações

## Objetivo

A R12 reorganiza o projeto para facilitar manutenção por outra pessoa sem
alterar contratos ou comportamento funcional. A revisão foi limitada a:

- separar arquivos Go mantendo os mesmos pacotes;
- mover tipos, constantes e helpers junto de seus domínios sem mudar
  assinaturas;
- arquivar código comprovadamente fora do build;
- separar fonte executável de relatórios e evidências;
- documentar arquitetura, rotas, IPC, páginas, build e manutenção;
- padronizar comandos de desenvolvimento;
- adicionar verificações automáticas de preservação;
- remover a exigência de root dos testes unitários de escrita RPZ;
- detectar conflito da porta do Manager antes de alterar o host.

Não foram alterados API HTTP, ações ou payloads IPC, instruções SQL, DOM/CSS do
frontend ativo, schema do banco ou fluxos de Unbound, Suricata, DHCP, nftables,
autenticação e atualizações.

## Divisão dos arquivos Go

### Net-Daemon

O antigo `cmd/netdaemon/main.go`, com aproximadamente quatro mil linhas, foi
dividido em arquivos do mesmo `package main`:

- `config.go`;
- `protocol.go`;
- `dispatcher.go`;
- `diagnostics.go`;
- `managed_services.go`;
- `updates.go`;
- `maintenance.go`;
- `suricata_runtime.go`;
- `connectivity.go`;
- `unbound_cache.go`;
- `unbound_system.go`;
- `main.go` como bootstrap e servidor IPC.

O compilador continua produzindo um único `secentral-netdaemon`.

### API de Configurações

`internal/api/settings.go` foi separado por assunto, ainda em `package api`:

- contratos e construção do handler;
- configurações gerais;
- sistema e serviços;
- usuários e sessões;
- segurança;
- manutenção e diagnóstico;
- helpers puros.

### Store SQLite

A abertura e migração permanecem em `internal/store/sqlite.go`. Os métodos foram
agrupados em:

- `connections.go`;
- `firewall.go`;
- `users.go`;
- `settings.go`;
- `blocklists.go`;
- `dns.go`;
- `network.go`, já existente.

As instruções SQL foram preservadas por fingerprint automático.

## Código arquivado

A antiga `webui/src/features/users` era um mockup sem import no registro de
páginas, shell, build ou ferramentas de paridade. Ela foi movida para:

```text
docs/archive/frontend/users-mockup/
```

O gerenciamento real de usuários continua em `features/settings`. Os hashes dos
arquivos arquivados foram registrados em `SOURCE-FILES.sha256`.

## Fonte, evidências e relatórios

Arquivos `BUILD-VALIDATION*` e `design-qa.md` saíram da raiz e foram movidos
para `docs/reports/build-validation`.

A entrega passa a ter dois pacotes independentes:

- `make package-source`: código, configurações e documentação operacional;
- `make package-evidence`: relatórios históricos e código arquivado.

## Documentação nova

- limite Manager / Net-Daemon;
- controle canônico de serviços;
- persistência SQLite;
- build e release;
- guia de manutenção;
- inventário HTTP gerado;
- inventário IPC gerado;
- inventário das páginas Vue gerado.

Os inventários são reproduzíveis e `make docs-check` falha quando ficam
desatualizados.

## Validações automáticas

### Preservação da R11

`check-preserved-contracts.py` mantém um snapshot da R11 e verifica:

- método, rota e RBAC HTTP;
- ações IPC no cliente e dispatcher;
- fingerprint das instruções SQL;
- hashes do frontend ativo, incluindo Vue, TypeScript e CSS;
- hashes dos contratos em `internal/model` e `internal/ipc`;
- declarações Go movidas dos três arquivos monolíticos.

### Organização

`check-source-layout.py` verifica:

- ausência de relatórios e imagens na raiz;
- código de usuários antigo fora do frontend ativo;
- limites conservadores para os arquivos divididos;
- presença da documentação e inventários obrigatórios;
- ausência de imports do código arquivado.

### Instalador

O instalador agora verifica a porta configurada antes de instalar pacotes ou
alterar o sistema. Uma porta ocupada pelo próprio `secentral-manager` é aceita
em atualização; um processo diferente, como o antigo `linuxfw`, interrompe a
instalação com diagnóstico.

## Teste RPZ sem root

A aplicação de propriedade `root:unbound` continua obrigatória em produção.
Nos testes, as funções de consulta do grupo e `chown` foram tornadas injetáveis,
permitindo simular a propriedade sem executar a suíte como root. O comportamento
real não ignora `EPERM`.

## Comandos normalizados

Foram adicionados ou padronizados:

```text
make help
make format
make format-check
make check-contracts
make test-backend
make test-frontend
make docs-generate
make docs-check
make verify
make package-source
make package-evidence
make package-release
```

## Validação executada neste ambiente

Passaram:

- 88 rotas backend, sendo 83 APIs;
- 71 chamadas frontend correspondentes;
- 19 rotas de Config/Sistema com RBAC esperado;
- 35 ações IPC com dispatcher correspondente;
- integridade de Configurações e serviços canônicos;
- integridade da tela Conexões e confiança DNS;
- preservação de API, IPC, SQL, frontend ativo e declarações movidas;
- verificação da estrutura e documentação;
- inventários gerados;
- `gofmt`;
- sintaxe dos scripts shell;
- detecção do toolchain Go do instalador;
- teste da porta ocupada pelo instalador;
- sintaxe de 33 arquivos JavaScript incorporados e de ferramentas;
- geração e checksum dos pacotes de fonte e evidências.

## Limitações da validação local

O ambiente possui Go 1.23.2 e não possui os módulos externos em cache, enquanto
o projeto exige Go 1.25+. Por isso, a suíte integral `go test ./...`, `go vet`, o
build dos dois binários e o build Vue limpo devem ser executados na VM. A R12
não é considerada validada para instalação até a conclusão do checklist da VM.

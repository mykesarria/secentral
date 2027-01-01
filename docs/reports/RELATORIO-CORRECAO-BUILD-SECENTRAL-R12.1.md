# SECENTRAL R12.1 — correção mínima de build

Data: 6 de agosto de 2026  
Base: `secentral-dev-0-1-0-consolidacao-segura-r12.tar.xz`

## Diagnóstico confirmado na VM

O instalador encontrou Go 1.26.0, verificou os módulos e iniciou `go test ./...`.
O pacote `cmd/netdaemon` não compilou por dois imports órfãos deixados pela
separação mecânica de `cmd/netdaemon/main.go` na R12:

- `internal/blocklist` em `cmd/netdaemon/suricata_runtime.go`;
- `os/signal` em `cmd/netdaemon/unbound_system.go`.

O comentário órfão de `parseFormat` no final de `suricata_runtime.go` também foi
removido. Nenhuma função, assinatura, condição, rota HTTP, ação IPC, SQL, DOM,
CSS ou fluxo de serviço foi alterado.

## Correção adicional da validação do pacote-fonte

O pacote-fonte exclui `docs/archive` intencionalmente, porque o arquivo histórico
é distribuído pelo pacote de evidências. Entretanto, `check-source-layout.py`
exigia esses arquivos mesmo dentro do pacote-fonte e faria `scripts/verify.sh`
falhar. A verificação agora valida o arquivo histórico quando ele está presente
no checkout de desenvolvimento, sem transformar evidências externas em
dependência do código executável.

## Validações realizadas neste ambiente

- `gofmt` nos arquivos corrigidos;
- análise AST de imports dos diretórios `cmd` e `internal`, sem novos imports
  aparentemente não utilizados;
- contratos HTTP/frontend;
- RBAC de Config;
- correspondência de ações IPC;
- controladores canônicos de Unbound, Suricata e DHCP;
- invariantes da tela Conexões e promoção DNS;
- preservação dos contratos da R11;
- layout da fonte e documentação;
- inventários de arquitetura;
- sintaxe dos scripts shell.

A suíte integral com Go 1.25+ não pôde ser repetida neste ambiente porque ele não
possui o toolchain e não consegue acessar `proxy.golang.org`. A VM que encontrou
o erro deve executar novamente `go test ./...` e o instalador antes de a revisão
ser homologada.

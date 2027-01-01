# Limite Manager / Net-Daemon

## Regra principal

O SECENTRAL é composto por dois executáveis com privilégios diferentes:

```text
navegador
   ↓ HTTPS autenticado
secentral-manager (usuário secentral)
   ↓ IPC JSON tipado em Unix socket
secentral-netdaemon (root, sandbox systemd)
   ↓
kernel, systemd, Unbound, Suricata, APT e arquivos protegidos
```

O Manager valida autenticação, RBAC, contratos HTTP, persistência e coordenação
de domínio. Ele não deve executar comandos mutáveis do sistema operacional.

O Net-Daemon aceita somente ações presentes no dispatcher fechado e valida
novamente os payloads antes de alterar o host. Um nome recebido do navegador
nunca é convertido diretamente em nome de unit ou comando.

## Organização do Net-Daemon

A R12 divide o antigo `cmd/netdaemon/main.go` sem criar novos pacotes nem mudar
assinaturas:

| Arquivo | Responsabilidade |
|---|---|
| `main.go` | bootstrap, servidor IPC, autorização e encerramento |
| `config.go` | leitura e validação de configuração |
| `protocol.go` | request, response e construção do dispatcher |
| `dispatcher.go` | allowlist e roteamento das ações IPC |
| `managed_services.go` | controle canônico e ciclo do Unbound |
| `suricata_runtime.go` | transições seguras do Suricata |
| `updates.go` | consulta APT privilegiada |
| `maintenance.go` | manutenção e configurações gerais do host |
| `diagnostics.go` | diagnósticos, comandos limitados e restore |
| `connectivity.go` | baseline de conectividade do firewall |
| `unbound_cache.go` | cache e estatísticas DNS |
| `unbound_system.go` | arquivos do Unbound e tomada do resolvedor |

Todos permanecem em `package main`; a compilação continua gerando um único
`secentral-netdaemon`.

## Como adicionar uma operação privilegiada

1. Defina um payload tipado em `internal/model` quando necessário.
2. Adicione um método específico ao cliente em `internal/ipc`.
3. Adicione uma ação literal ao `Dispatcher.Handle`.
4. Valide campos e limites no Net-Daemon.
5. Não aceite comando, caminho ou unit arbitrários.
6. Adicione testes de autorização, payload e falha.
7. Atualize o inventário com `make docs-generate`.

O inventário vigente está em `docs/generated/ipc-actions.md`.

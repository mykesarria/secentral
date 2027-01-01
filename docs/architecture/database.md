# Persistência SQLite

## Princípios

- O banco é aberto por `internal/store.Open` com WAL e foreign keys.
- A conexão usa um único escritor para respeitar o modelo do SQLite.
- Migrações permanecem centralizadas em `internal/store/sqlite.go`.
- Handlers dependem de interfaces pequenas e não executam SQL diretamente.
- Alterações de schema exigem migração compatível, teste de upgrade e backup.

## Organização R12

A divisão é física; todos os arquivos continuam em `package store` e o SQL não
foi alterado.

| Arquivo | Conteúdo |
|---|---|
| `sqlite.go` | abertura, fechamento e migrações |
| `sqlite_dashboard.go` | migração das colunas de métricas do Dashboard |
| `connections.go` | logs de conexão, timeline e métricas do dashboard |
| `firewall.go` | regras de firewall e NAT |
| `network.go` | interfaces, rotas, gateways, DHCP e inventário de rede |
| `users.go` | usuários, login, bloqueio e sessões |
| `settings.go` | configuração chave/valor |
| `blocklists.go` | fontes e estado de blocklists |
| `dns.go` | overrides DNS |

## Mudanças de schema

Antes de alterar SQL:

1. faça backup de um banco real;
2. adicione migração idempotente;
3. teste banco vazio e banco da versão anterior;
4. execute `PRAGMA quick_check`;
5. valide rollback da aplicação quando a persistência falhar;
6. atualize os testes e a documentação.

A R12 mantém um fingerprint das instruções SQL da R11 em
`docs/reference/contracts/r11-preservation.json` e o verifica automaticamente.

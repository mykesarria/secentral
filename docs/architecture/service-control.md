# Controle canônico de serviços

## Entrada única

Toda tela usa o mesmo contrato:

```http
GET  /api/system/services
POST /api/system/services/{id}/{action}
```

Ações aceitas: `start`, `stop` e `restart`. O identificador do serviço passa por
allowlist. Não existem rotas paralelas de DNS, IDS/IPS ou Config para executar a
mesma ação.

```text
DNS / IDS-IPS / Rede / Config
              ↓
managedServices.ts
              ↓
POST /api/system/services/{id}/{action}
              ↓
coordenador do Manager
              ↓
controlador especializado
              ↓
IPC tipado
              ↓
Net-Daemon
```

## Controladores especializados

- **Unbound:** valida configuração, inicia, assume o resolvedor, verifica fluxo,
  reconcilia cache e dnstap e executa rollback quando necessário.
- **Suricata:** valida interface, YAML e regras, prepara nftables/NFQUEUE e
  preserva o estado anterior em caso de falha.
- **DHCP:** valida modo, interfaces, escopos e reservas antes de aplicar a
  configuração persistida.
- **Manager e Net-Daemon:** somente reinício adiado pela interface.
- **nftables:** reaplicação da política persistida; não é tratado como daemon
  comum.

## Regra para manutenção

Uma nova tela pode reutilizar a rota, mas não pode criar um atalho para
`systemctl`. A mesma ação deve chegar ao mesmo controlador, independentemente
do local da interface que a iniciou.

O inventário HTTP gerado está em `docs/generated/http-routes.md`.

# Guia rápido para manutenção

## Antes de alterar

1. leia `docs/architecture/overview.md`;
2. identifique se a mudança pertence ao Manager, Net-Daemon, frontend ou store;
3. consulte os inventários em `docs/generated`;
4. confirme a versão funcional usada para rollback;
5. não combine refatoração, redesenho e mudança de comportamento na mesma
   revisão.

## Alteração de tela Vue

- edite apenas a feature proprietária;
- transporte HTTP fica em `*.api.ts`;
- tipos ficam em `types.ts`;
- normalização pura fica em `*.utils.ts`;
- lifecycle e estado ficam no composable;
- estilos específicos ficam no CSS da feature;
- atualize componentes compartilhados somente quando todas as telas consumidoras
  forem testadas.

## Alteração backend

- mantenha handlers finos;
- valide entrada antes de persistir ou chamar IPC;
- use interfaces do store;
- operações privilegiadas passam pelo cliente IPC;
- preserve rollback em fluxos de rede, DNS, firewall e serviços.

## Checklist mínimo

```bash
make format-check
make check-contracts
make docs-check
make test-backend
make test-frontend
make build
```

Depois, execute os testes reais na VM para systemd, nftables, Unbound, dnstap,
Suricata, DHCP, APT e reboot. Testes simulados não substituem essa etapa.

## Revisões conservadoras

Quando o objetivo for somente organização:

- mova declarações sem alterar assinaturas;
- não mude rotas, payloads, SQL, DOM ou CSS;
- compare inventários antes e depois;
- gere patch de movimentação;
- descreva explicitamente qualquer arquivo arquivado.

# Identidade de endpoints na tela Conexões

## Objetivo

A tela Conexões representa dois conceitos que não podem ocupar o mesmo campo:

- **identidade do endpoint remoto**: nome da máquina ou dispositivo associado ao IP remoto;
- **domínio DNS do fluxo**: nome consultado pela aplicação e correlacionado ao destino.

Um PTR reverso identifica, no máximo, o host de um endereço. Ele não prova qual domínio a aplicação acessou. Por isso, nomes como `_gateway` e `_localdnsstub` nunca são apresentados como domínio nem como hostname real.

## Modelo exposto pela API

Os fluxos ao vivo e o histórico normalizado podem apresentar:

```json
{
  "remote_ip": "192.168.122.50",
  "remote_host": "notebook-ti",
  "remote_host_source": "dhcp",
  "remote_host_confidence": "high",
  "remote_host_observed_at": "2026-08-06T20:00:00Z",
  "local_host": "firewall-jru",
  "domain": "portal.example",
  "dns_source": "dnstap",
  "dns_confidence": "high",
  "process_name": "sshd",
  "process_user": "root"
}
```

Os campos são aditivos. Rotas HTTP, ações IPC e schema SQL não foram alterados.

## Fontes e prioridade

A melhor identidade é escolhida de forma monotônica. Uma fonte fraca nunca substitui uma fonte mais confiável.

1. nome definido manualmente no inventário;
2. reserva DHCP;
3. lease DHCP ativo;
4. `/etc/hosts`;
5. mDNS, LLMNR ou NetBIOS;
6. inventário de dispositivos observado por IP/MAC;
7. PTR reverso válido;
8. IP como fallback visual.

A associação IP/MAC usa o snapshot de vizinhos do Net-Daemon e a tabela de dispositivos existente. Nenhuma varredura ativa ou novo comando privilegiado foi introduzido.

## Atualização

O Manager inicia um worker de identidade junto com o worker de correlação DNS. A cada 15 segundos ele combina:

- vizinhos ARP/NDP observados;
- leases DHCP ativos;
- reservas DHCP persistidas;
- nomes manuais e nomes já conhecidos no inventário.

Falhas transitórias de IPC ou SQLite não apagam o último índice válido. Consultas PTR permanecem assíncronas e com confiança baixa.

## Regras de apresentação

- hostname conhecido: `notebook-ti` na linha principal e `192.168.122.50:porta` abaixo;
- hostname desconhecido: IP na linha principal e `Nome não identificado` abaixo;
- `_gateway`, `_localdnsstub`, localhost e IPs devolvidos como nomes são descartados;
- domínio DNS aparece em coluna independente;
- hostname local e processo associado aparecem nos detalhes;
- o CSV exporta hostname, origem, confiança, hostname local e processo.

## Compatibilidade histórica

O banco continua usando as colunas existentes. Ao persistir um fluxo encerrado:

- o domínio DNS é armazenado quando existir;
- na ausência de domínio, a melhor identidade remota pode ocupar o campo legado junto com sua origem;
- na leitura, o Manager separa novamente domínio e hostname conforme a origem armazenada.

Isso preserva instalações antigas sem migração SQL.

## Verificações

- `scripts/check-connections-integrity.py` verifica os contratos estáticos;
- `webui/tools/behavior/check-connections-identity.mjs` executa o normalizador compilado e testa rejeição de PTR sintético, separação hostname/domínio e compatibilidade histórica;
- `webui/tools/build/check-asset-graph.mjs` impede referências a chunks ausentes;
- Os checkers semânticos ativos (`check-backend-contracts.py`, `check-ipc-integrity.py`, `check-connections-integrity.py` e `check-phases1-6-closure.py`) preservam API, IPC e comportamento atual sem prender a árvore a hashes históricos de R11.

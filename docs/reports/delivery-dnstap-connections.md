# SECENTRAL - dnstap e tela de Conexoes

## Resultado da ordem de implementacao

1. Separacao formal Host/Gateway: concluida no modelo, validacao, conntrack e nftables.
2. Regras nftables por modo: concluida; Host nao cria forward/NAT, Gateway cria input/output/forward e NAT.
3. dnsobserver: concluido em `internal/dnsobserver`.
4. Integracao com Unbound: concluida via dnstap CLIENT_RESPONSE, Frame Streams bidirecional e socket Unix.
5. Indice DNS com TTL: concluido por `(client_ip, answer_ip)`, com aliases, CNAME, A/AAAA, limite de memoria e limpeza.
6. Enriquecimento do conntrack: concluido com direcao, endpoints normalizados, NAT, DNS e processo no modo Host.
7. Campos na API: concluido, incluindo origem/confianca DNS e estado do observador.
8. Tela de Conexoes: concluida com filtros, detalhes, aliases, processo, NAT, taxas e exportacao.
9. Identificacao de processos no Host: concluida por `/proc/net/*` e `socket:[inode]`, com limitacoes documentadas.
10. DNS externo, DoT, DoH e VPN: tratados como limitacoes explicitas na documentacao e na semantica da interface.

## Arquitetura DNS adotada

O Unbound envia apenas eventos `CLIENT_RESPONSE` pelo dnstap. O manager decodifica:

- Frame Streams bidirecional;
- envelope protobuf dnstap;
- mensagem DNS em wire format;
- endereco do cliente;
- dominio e tipo da consulta;
- A, AAAA e CNAME;
- horario e TTL.

O indice principal e:

```text
(client_ip, answer_ip) -> observacoes DNS validas pelo TTL
```

Fallbacks:

1. dnstap por cliente: confianca alta;
2. cache global do Unbound: confianca media;
3. PTR: confianca baixa;
4. sem associacao: nenhum dominio e inventado.

Uma associacao confirmada e mantida durante a vida do fluxo. O vencimento do TTL impede novas associacoes, mas nao apaga o dominio de uma conexao ja correlacionada.

## Dois binarios, nao tres

Foi mantida a arquitetura com dois binarios:

- `secentral-netdaemon`: unico processo privilegiado;
- `secentral-manager`: processo sem privilegios, API/UI e receptor dnstap.

O receptor esta isolado no pacote `internal/dnsobserver` e usa:

```text
/run/secentral-dnstap/dnstap.sock
```

Permissoes:

- diretorio: `0750`;
- socket: `0660`;
- grupo dedicado: `secentral-dnstap`;
- membros: usuarios `secentral` e `unbound`.

O usuario do Unbound nao entra no grupo principal `secentral`, que possui acesso ao IPC privilegiado do netdaemon.

Um terceiro servico so passa a valer a pena se houver pelo menos um destes requisitos:

- taxa sustentada muito alta de eventos DNS;
- necessidade de reinicio independente;
- isolamento de falha do parser em processo separado;
- varios resolvedores enviando dnstap;
- persistencia ou fila propria de eventos.

## Melhorias adicionais desta rodada

- limite de streams dnstap concorrentes;
- limite de chaves e registros do indice;
- indice secundario O(1) para consultas do host via loopback;
- socket e diretorio com permissoes testadas;
- modo Frame Streams bidirecional explicito no Unbound;
- deteccao de suporte `--enable-dnstap` no instalador;
- fallback automatico quando dnstap estiver indisponivel;
- workflow de CI com Go 1.25.x e teste opcional com Unbound real;
- `scripts/verify.sh` com falha clara quando a toolchain e antiga;
- arquivos scratch excluidos de builds por build tag;
- migracao do historico para DNS/processo/NAT.

## Como validar

```bash
./scripts/verify.sh
```

Com Unbound real compilado com dnstap:

```bash
./scripts/verify.sh --unbound
```

O pacote-fonte nao inclui binarios antigos em `dist/`. Gere-os somente depois de a verificacao passar:

```bash
make build
```

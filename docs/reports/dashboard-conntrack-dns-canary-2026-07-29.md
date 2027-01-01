# Dashboard, conntrack e canário DNS — 2026-07-29

## Escopo

Patch incremental sobre a interface Vue, preservando a identidade visual da
versão 14 e o `dashboard.html` original como fallback em `/dashboard`.

## Dashboard

- A coluna formada por **Tabela de estados** e **Updates do Sistema** ocupa a
  mesma altura do card **Serviços do Sistema**.
- O espaço adicional fica na área central do anel de updates; cabeçalho,
  resumo e ações continuam agrupados por proximidade.
- **Tabela de estados** passa a receber totais TCP e UDP de todas as conexões,
  usando as mesmas tabelas Netlink IPv4/IPv6 da tela de Conexões.
- Os campos legados `tcp_established` e `udp_unreplied` continuam presentes na
  API para não quebrar o fallback HTML durante a transição.

## Conexões

- O cartão `TCP established` foi substituído por `TCP`.
- TCP e UDP representam todos os fluxos do resultado filtrado.
- Busca, protocolo, direção, estado, cliente, porta, domínio, período e
  exibição de conexões locais atualizam os cartões.
- `ESTABLISHED` permanece disponível como filtro explícito de estado.

## DNS e blocklists

- O canário percentual agora compara volumes somente quando a assinatura das
  fontes DNS, formatos e overrides é a mesma.
- Habilitar ou desabilitar uma lista recalibra a referência sem remover os
  limites absolutos, a proteção de domínios essenciais ou a validação do
  Unbound.
- O snapshot simples das versões anteriores é migrado para JSON versionado.
  Como o valor antigo não registra suas fontes, a primeira atualização
  bem-sucedida apenas estabelece a nova referência.
- O caso observado de `20558` para `169944` domínios deixa de ser um falso
  positivo quando houve mudança de política; o mesmo crescimento continua
  bloqueado se as fontes forem idênticas.
- O cache DNS não é solicitado pela interface enquanto o Unbound estiver
  inativo. O Net-Daemon também retorna uma lista vazia para clientes diretos da
  API nessa condição, evitando o `502`.
- `/favicon.ico` passa a responder com um ícone vetorial embutido.

Os códigos mostrados no console enviado eram `502 Bad Gateway`, não `504`.
Nesse caso, o Manager estava expondo corretamente a rejeição do canário
retornada pelo Net-Daemon. O aviso `content.js` sobre `longtask` vem de uma
extensão do navegador e não do SECENTRAL.

## Validação executada

- `npm run build`: **PASS**
  - paridade: 13 telas Vue promovidas e 1 tela exclusivamente nativa;
  - `vue-tsc --noEmit`: **PASS**;
  - Vite: **PASS**.
- Bundle produzido:
  - `index-csBzNBOJ.js`;
  - `index-B8NSn-Cs.css`.
- sintaxe dos scripts Shell e Node: **PASS**;
- descoberta/reutilização do Go privado e retries do instalador: **PASS**;
- fail-fast do build de origem no instalador: **PASS**;
- unidades systemd: **PASS**;
- paridade do login e do fallback HTML embutidos: **PASS**;
- hash do fallback `dashboard.html` preservado: **PASS**.

## Validação pendente na VM

Este ambiente não possui `go` nem `gofmt`. O instalador da VM deve executar:

1. `go test ./...`;
2. compilação dos binários;
3. instalação e verificação dos serviços.

Depois da instalação, validar:

1. alinhamento inferior entre Updates e Serviços;
2. totais TCP/UDP no Dashboard e em Conexões;
3. filtro `ESTABLISHED` alterando dinamicamente o total TCP;
4. atualização das listas que antes produzia o falso positivo;
5. ausência de `502` em `/api/dns/cache` com o Unbound parado;
6. resposta `200` de `/favicon.ico`.

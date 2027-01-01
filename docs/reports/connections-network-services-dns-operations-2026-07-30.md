# Serviços de rede e operação de eventos DNS — 2026-07-30

## Escopo

Esta entrega mantém os bloqueios DNS na tela DNS e transforma a composição da
tela Conexões em uma leitura rápida dos fluxos realmente observados pelo
conntrack.

## Tela DNS

- busca por domínio ou cliente nos eventos dnstap;
- filtros Todos, Bloqueados e Permitidos com totais;
- tag `BLOQUEADO · DNS` para decisões RPZ;
- ação `Permitir domínio` somente em eventos bloqueados;
- confirmação antes da criação da whitelist;
- recompilação e aplicação imediata da política agregada;
- estado distinto quando a exceção foi salva, mas o reload falhou;
- indicação de domínio já permitido para evitar duplicidade.
- paginação do resultado filtrado em 10, 20 ou 50 eventos.

Os eventos permanecem históricos: permitir um domínio não altera a decisão do
evento que já ocorreu.

## Tela Conexões

- o gráfico de linhas `Protocolos` foi renomeado para `Transporte`;
- ICMP e ICMPv6 formam a série ICMP;
- `Outros` continua visível e exclui TCP, UDP, ICMP e ICMPv6;
- a rosca `Estados TCP` foi substituída por `Serviços de rede`;
- categorias: HTTPS/TLS, HTTP, DNS/DoT, SSH/SFTP, NTP, QUIC/HTTP3, ICMP e
  Outros;
- classificação idêntica no modo ao vivo e na agregação histórica SQLite;
- estados TCP continuam em um resumo diagnóstico compacto com detalhamento por
  tooltip.

A classificação de serviços é estimada por protocolo e porta. Ela não realiza
inspeção de conteúdo nem tenta substituir telemetria de camada de aplicação.

## Polimento dos gráficos

Os tooltips de todas as séries do Dashboard, dos gráficos de Transporte e
Direção e da rosca de Serviços de rede usam indicadores circulares de 7 px.
Eles substituem os quadrados padrão do Chart.js e acompanham o formato das
legendas visíveis nos cartões.

## Blocklists IP no Firewall

- a entrada independente de Blocklists foi removida da barra lateral de
  `/app`;
- a função foi incorporada como subguia **Blocklists IP** do Firewall;
- a API é consultada com `category=ip`, sem misturar fontes DNS;
- Spamhaus DROP, FireHOL Level 1 e Abuse.ch Feodo Tracker permanecem
  pré-configuradas e desativadas por padrão;
- contagem de entradas, fontes ativas, catálogo e última atualização são dados
  reais da API;
- os valores demonstrativos de drops e horário foram removidos;
- fontes personalizadas aceitam nome, URL HTTPS e formato fixo IP/CIDR;
- somente fontes personalizadas podem ser excluídas pela interface.

## Validação

| Verificação | Resultado |
| --- | --- |
| `vue-tsc --noEmit` e build Vite | PASS |
| testes `internal/api` | PASS |
| testes `internal/store` | PASS |
| ICMP separado de Outros no histórico | PASS |
| ICMP classificado como serviço ICMP | PASS |
| paginação DNS em 10, 20 e 50 | PASS |
| Blocklists IP isoladas por `category=ip` | PASS |
| página independente de Blocklists removida de `/app` | PASS |
| valores demonstrativos removidos do painel IP | PASS |
| testes dnstap e IPC que abrem socket Unix no sandbox | bloqueados pelo ambiente |

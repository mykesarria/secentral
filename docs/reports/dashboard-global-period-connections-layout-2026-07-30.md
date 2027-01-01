# Período global do Dashboard e layout de Estados TCP — 2026-07-30

## Escopo

Esta entrega conclui dois ajustes nas telas Dashboard e Conexões:

- reposicionamento da legenda de Estados TCP à direita, mantendo valores
  alinhados e ampliando a área da rosca à esquerda/centro;
- promoção do seletor de período do Dashboard para filtro global das métricas
  que possuem histórico compatível.

## Dashboard

O controle agora aparece antes dos quatro cartões principais e usa o rótulo
**Período do Dashboard**. No modo histórico:

- download e upload representam o total de bytes transferidos;
- Bloqueios DNS representa a soma dos deltas RPZ;
- CPU, memória, disco, I/O e conntrack representam médias do período;
- os quatro gráficos continuam usando a mesma consulta agregada;
- temperatura, uptime, APT, endereços, capacidade/protocolos do conntrack e
  Serviços do Sistema continuam mostrando o estado atual.

O cartão **Alertas IDS** não possui mais o sufixo fixo “24h”. Ele permanece sem
valor até que a integração do Suricata persista eventos com timestamp.

## Histórico de tráfego

O Manager passa a persistir deltas dos contadores `rx_bytes` e `tx_bytes` das
interfaces escolhidas para os modos Host e Gateway. A migração SQLite adiciona
as colunas de forma compatível com bancos existentes. Amostras anteriores à
migração são identificadas como indisponíveis, evitando exibir `0 B` como se
fosse um total histórico real.

## Validação

| Verificação | Resultado |
| --- | --- |
| Paridade das telas Vue | PASS |
| `vue-tsc --noEmit` | PASS |
| Build de produção Vite | PASS |
| Sintaxe dos scripts shell | PASS |
| Testes Go | NÃO EXECUTADOS — Go indisponível no ambiente de validação |

Os testes Go foram atualizados para cobrir seleção de interfaces, deltas de
tráfego, agregação SQLite e resposta temporal da API. Eles devem ser executados
na VM de desenvolvimento antes da instalação.

# Gateway: permanência de DNS e precisão de Conexões — 2026-08-25

## Evidência física

Equipamento SECENTRAL em modo Gateway:

- LAN: `192.168.10.1/24`;
- cliente analisado: `192.168.10.110`;
- WAN durante a falha: `198.51.100.87/24`;
- DNS recebido da rede WAN: `198.51.100.246`.

Depois da mudança da WAN, o Unbound continuava ativo, mas `dig` no próprio
SECENTRAL mostrava `SERVER: 198.51.100.246#53`. Alterar manualmente
`/etc/resolv.conf` para `127.0.0.1` restaurou a resolução local e o sinal DNSSEC.
Logo, serviço ativo não era evidência de que o sistema operacional ainda usava
o Unbound.

## CSVs de Conexões

| Exportação | Fluxos do cliente | Fluxos de aplicação elegíveis | Alta confiança | Média confiança | DNS direto porta 53 |
|---|---:|---:|---:|---:|---:|
| primeira | 1.811 | 484 | 56 | 21 | 1.325 |
| segunda | 2.223 | 690 | 59 | 24 | 1.531 |

Na primeira captura, 992 consultas porta 53 foram para `9.9.9.9` e 333 para
`1.1.1.1`. Na segunda, foram 1.198 e 333, respectivamente. Isso explica por
que quase não houve correlação alta para `192.168.10.110`: o dnstap não pode
atribuir ao cliente uma consulta que nunca atravessou o Unbound.

O denominador antigo também misturava os próprios fluxos DNS com conexões de
aplicação. Esses 1.325/1.531 registros nunca poderiam receber o domínio
retornado pela própria consulta e faziam a precisão visual parecer ainda pior.

## Correção aplicada

- reconciliação de boot regenera o Unbound a partir do SQLite;
- monitor de dez segundos repara DNS por interface após reconexão da WAN;
- serviço Unbound e demais serviços gerenciados persistem enable/disable;
- Anti-Bypass redireciona TCP/UDP 53 da LAN ao Unbound e bloqueia TCP/UDP 853;
- política DNS sobrevive à reaplicação independente de Firewall e NAT;
- Conexões mede alta confiança somente entre fluxos de aplicação elegíveis;
- estado desejado e estado efetivo do Anti-Bypass são exibidos separadamente.

DoH em porta 443 permanece fora desta regra baseada em porta. Cobertura segura
exigirá inteligência de destinos e política própria, sem classificar todo HTTPS
como DNS.

## Reteste obrigatório

1. habilitar Unbound e Anti-Bypass;
2. no cliente, abrir novos domínios e executar `dig @1.1.1.1 example.com`;
3. confirmar dnstap com `client_ip=192.168.10.110` e novas conexões de alta
   confiança;
4. confirmar que DoT/DoQ direto em 853 é bloqueado e aparece no NFLOG;
5. trocar a rede WAN e aguardar até dez segundos;
6. confirmar que o SECENTRAL não usa o DNS do gateway WAN;
7. reiniciar e repetir a verificação de serviço, resolver e nftables.

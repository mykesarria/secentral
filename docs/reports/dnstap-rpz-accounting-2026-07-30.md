# Contabilização DNS/RPZ por dnstap — 2026-07-30

## Causa

O receptor dnstap já aceitava eventos `CLIENT_RESPONSE`, mas descartava a
resposta quando ela não continha A ou AAAA. O bloqueio produzido pela zona RPZ
agregada do SECENTRAL usa `CNAME .`, que resulta em `NXDOMAIN` sem endereço de
resposta. Por isso o acesso era bloqueado e, ao mesmo tempo, não entrava no
contador nem em uma lista de eventos.

## Implementação

- o parser passa a aceitar respostas negativas sem A/AAAA;
- o Unbound usa `rpz-signal-nxdomain-ra: yes`;
- `NXDOMAIN` com RA desmarcado é classificado como `rpz-nxdomain`;
- `NXDOMAIN` legítimo do upstream, com RA presente, continua permitido;
- o índice dnstap mantém totais cumulativos, taxas em janela de 10 segundos e
  até 200 eventos recentes;
- `/api/metrics` e o stream SSE recebem os totais dnstap antes de alimentar o
  Dashboard e o histórico compacto;
- `/api/dns/stats` usa os totais exatos quando há um stream ativo;
- `/api/dns/events` expõe horário, cliente, domínio, tipo, código de resposta,
  transporte e decisão;
- a visão DNS mostra a tabela de eventos recentes no lugar do cache positivo,
  que não podia representar bloqueios.

O detalhamento recente permanece em memória; somente os deltas agregados usados
pelo Dashboard são persistidos em SQLite. Isso limita escrita e crescimento do
banco em ambientes com grande volume DNS.

## Compatibilidade

A classificação exata requer Unbound 1.15.0 ou superior compilado com
`--enable-dnstap`. O instalador só ativa a fonte autoritativa quando os dois
requisitos são atendidos. Em versões antigas, a configuração continua válida e
o sistema mantém os fallbacks de estatísticas/cache.

## Validação

| Verificação | Resultado |
| --- | --- |
| Parser DNS: RA presente/ausente | PASS |
| Parser dnstap: RPZ NXDOMAIN sem A/AAAA | PASS |
| NXDOMAIN upstream não classificado como bloqueio | PASS |
| Contadores e janela recente do índice | PASS |
| Integração dos totais em `/api/metrics` | PASS |
| Endpoint `/api/dns/events` | PASS |
| Testes direcionados Go | PASS |
| `go vet ./...` | PASS |
| `vue-tsc --noEmit` | PASS |
| Build Vite de produção | PASS |
| Sintaxe dos scripts shell | PASS |

A suíte Go completa compilou todos os pacotes. Quatro testes antigos que criam
sockets Unix não puderam executar no sandbox de validação (`operation not
permitted`); os testes equivalentes devem ser repetidos na VM com
`go test ./...`.

## Teste operacional na VM

Depois da reinstalação/atualização:

```bash
sudo unbound-checkconf /etc/unbound/unbound.conf
sudo systemctl restart secentral-manager unbound
dig @127.0.0.1 ads.google.com A
curl -b <cookie-da-sessao> \
  'http://127.0.0.1:8080/api/dns/events?blocked=true&limit=10'
```

O `dig` deve receber `NXDOMAIN`, e o endpoint deve mostrar `ads.google.com` com
`blocked: true` e `action: "rpz-nxdomain"`.

# Dashboard histórico e telemetria DNS/RPZ — 2026-07-29

## Resultado

O gráfico de segurança da Dashboard deixou de depender dos campos inexistentes
`drops` e `passes`. O Net-Daemon agora consulta, sem zerar, os contadores
estendidos do Unbound:

- `num.rpz.action.nxdomain`;
- `num.rpz.action.nodata`;
- `num.rpz.action.drop`;
- `total.num.queries`.

O contrato `dns_policy` entrega contadores cumulativos e taxas entre duas
fotografias. A interface apresenta:

- **Bloqueios DNS** no cartão superior;
- **DNS — Bloqueados × Permitidos** nos gráficos;
- consultas por segundo em Ao vivo;
- consultas por intervalo no histórico.

Pacotes descartados por nftables e alertas Suricata não são somados a consultas
DNS. Essas fontes exigem um ledger futuro com unidade, origem e janela temporal
explícitas.

## Histórico leve

O Manager persiste somente valores numéricos usados pelos gráficos:

- CPU, memória e disco;
- download/upload;
- leitura/escrita de disco;
- total do conntrack;
- deltas DNS bloqueados e permitidos.

A amostragem ocorre a cada 30 segundos. Com a Dashboard aberta, ela reutiliza a
coleta já feita para o SSE. Sem cliente conectado, o poller consulta o
Net-Daemon apenas quando uma nova amostra vence, duas vezes por minuto. A
retenção é de 30 dias.

`GET /api/dashboard/timeline` agrega de 24 a 120 intervalos no SQLite. A
interface solicita 60 e só chama o endpoint quando o período muda. Ao vivo
permanece o modo padrão.

## Interface

- períodos de 15 minutos, 1 hora, 6 horas, 24 horas, 7 dias e personalizado;
- controles Vue tematizados, sem seletor ou calendário nativo;
- lacunas históricas não são desenhadas como valores zero;
- tooltips históricos mostram data e hora;
- legendas continuam ocultando/restaurando cada série;
- cartões de estado atual continuam ao vivo quando os gráficos exibem outro
  período;
- espaçamento interno das colunas operacionais usa 12 px e ambas ocupam a mesma
  altura, sem alterar as dimensões dos cartões existentes.

## Conexões

- Estados TCP usa colunas independentes para cor, rótulo e número;
- todos os números ficam alinhados pela borda direita;
- cada item da legenda oculta/restaura a própria fatia da rosca;
- a preferência sobrevive à reconstrução do gráfico;
- Top Conexões ganhou hierarquia de domínio, metadado, quantidade e tráfego,
  além de realce discreto de linha, sem aumentar o cartão.

## Validação executada

| Verificação | Estado | Resultado |
| --- | --- | --- |
| Paridade Vue/fallback | PASS | 13 telas promovidas, uma nativa adicional e zero páginas legadas na composição |
| Type-check Vue | PASS | `vue-tsc --noEmit` |
| Build Vite | PASS | bundle de produção regenerado |
| Formatação Go | PASS | `gofmt -l cmd internal` sem saída |
| Race tests das áreas alteradas | PASS | Manager, Net-Daemon, API, SQLite e Netlink |
| `go vet` das áreas alteradas | PASS | nenhuma ocorrência |
| Build Go | PASS | Manager e Net-Daemon com Go 1.26.5 e `CGO_ENABLED=0` |
| Inspeção visual 1920×1080 | PASS | nenhum overflow horizontal; grades de mesma altura |
| Histórico visual | PASS | 60 intervalos, lacunas preservadas e uma requisição na troca de período |
| Legenda Estados TCP | PASS | todas as bordas direitas coincidentes e clique `aria-pressed=true → false` |
| Suíte integral `go test ./...` | FAIL (ambiente) | o sandbox recusou criação de sockets Unix apenas em `internal/dnsobserver` e `internal/ipc`; todos os demais pacotes concluíram |
| Validação Linux real | NOT RUN | requer a VM com Unbound, nftables e serviços instalados |

O fallback clássico não foi editado.

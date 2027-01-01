# Central de Segurança — Fase S5 canônica — 2026-08-20

## Objetivo

Restabelecer a numeração original do plano incremental e registrar o estado
funcional correspondente à S5: chkrootkit integrado como scanner, parser,
histórico e UI, sobre S1 SecurityView, S2 Tetragon interno, S3 Visão geral e
S4 Lynis.

## Correção de numeração

Uma entrega intermediária havia antecipado a Visão geral para a etiqueta S2,
deslocando Lynis para S3 e chkrootkit para S4. Nenhuma etapa funcional foi
pulada. Nesta entrega os contratos cumulativos voltam a refletir o roteiro:

| Fase canônica | Entrega funcional |
|---|---|
| S1 | SecurityView + navegação Segurança |
| S2 | Tetragon dentro de Segurança, backend preservado |
| S3 | Visão geral com Tetragon + Suricata + Firewall + DNS |
| S4 | Lynis scanner + parser + histórico |
| S5 | chkrootkit scanner + parser + histórico |
| S6 | Achados normalizados |
| S7 | Correlação |
| S8 | Automação/enforcement após correlação |

## Escopo desta entrega

Não há mudança de comportamento privilegiado em relação ao scanner chkrootkit
já validado. A S5 canônica corrige marcadores, documentação, testes cumulativos
e assets embutidos para que o código instalado e os contratos usem a mesma
numeração. APIs, IPC, SQLite, parser, instalação segura e limites Host/Gateway
permanecem preservados.

## Garantias

- S1 a S5 têm checkers separados e cumulativos;
- S2 não exige a Visão geral para provar o encapsulamento do Tetragon;
- S3 valida a Visão geral original de quatro fontes e permite extensões posteriores;
- S4 valida Lynis e seus limites de execução/instalação;
- S5 valida chkrootkit e seus limites de execução/instalação;
- nenhum checker de fase exige que uma feature futura permaneça desabilitada depois de promovida;
- S6 continua fora do escopo: ainda não existe uma entidade transversal de Achados normalizados.

## Limite de fase

A S5 não cria `security_findings`/`security_scan_runs`, API transversal de achados,
correlação entre fontes ou enforcement automático. Esses itens permanecem
explicitamente reservados a S6, S7 e S8, respectivamente.

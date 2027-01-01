# Gráfico temporal de Conexões — 2026-07-29

## Resultado

A tela Vue de Conexões passou a usar um único gráfico temporal tanto para o
conntrack ao vivo quanto para os períodos históricos.

Foram adicionadas três perspectivas:

- protocolos;
- direção;
- estados TCP.

## Modo ao vivo

A consulta ao conntrack permanece em 3 segundos. Entre as fotografias, o
frontend usa `requestAnimationFrame`, deslocamento de 125 ms, interpolação
quadrática e desfoque simétrico de sete pontos — os mesmos parâmetros do
Dashboard. A janela contém 480 pontos, equivalentes a cerca de 60 segundos.

As séries brutas de todas as perspectivas continuam avançando, mas somente as
séries visíveis passam pelo desfoque a cada quadro de atualização. Isso permite
troca imediata de perspectiva com menor custo na VM.

## Histórico

Foi criado o endpoint autenticado:

```http
GET /api/connections/timeline
```

Ele agrega diretamente no SQLite todo o período selecionado, sem o limite de
10.000 registros usado pela tabela. A API:

- aceita 24 a 120 intervalos;
- usa 60 intervalos na interface;
- preenche intervalos sem ocorrências;
- limita a consulta a 90 dias;
- aplica protocolo, direção, estado, cliente, porta, busca, domínio e conexões
  locais;
- usa um índice de expressão sobre a última observação do fluxo.

## Decisões de UX

Não foram criados vários cards nem gráficos de pizza. Uma perspectiva por vez
mantém a continuidade visual, evita onze linhas simultâneas e prioriza a
pergunta operacional principal: **quando a atividade subiu ou caiu?**

A legenda ao vivo mostra a fotografia atual. A legenda histórica mostra o total
do período. Estados TCP históricos são o último estado observado antes do
encerramento do registro, não uma sequência completa de transições.

## Cobertura adicionada

- teste do handler para preenchimento de intervalos e encaminhamento de filtros;
- teste SQLite para totais, perspectivas, filtro combinado e ocultação de
  loopback;
- cenário SQLite com 10.001 registros para impedir regressão ao limite da
  tabela;
- critérios de validação manual para suavidade, pausa, filtros e períodos.

## Validação executada nesta entrega

| Verificação | Estado | Resultado |
| --- | --- | --- |
| Paridade das telas Vue | PASS | 13 telas promovidas, uma tela nativa adicional e zero telas legadas na composição |
| Type-check Vue | PASS | `vue-tsc --noEmit` |
| Build Vite de produção | PASS | bundle regenerado em `cmd/manager/web/app` |
| Build limpo a partir do `.tar.xz` | PASS | `npm ci` e build repetidos após extrair o pacote sem `node_modules` |
| Fallback clássico | PASS | fonte e cópia incorporada mantiveram o mesmo SHA-256 |
| Consulta e índice SQLite | PASS | agregação, filtro de cliente legado e plano usando o índice de expressão |
| Fixture acima de 10.000 linhas | PASS | 10.001 linhas criadas sem truncamento da consulta |
| Sintaxe Bash e teste do instalador | PASS | retry e fail-fast preservados |
| Formatação/sintaxe dos arquivos Go alterados | PASS | formatter Go compatível executado nos cinco arquivos |
| `go test -race ./...` e `go vet ./...` | NOT RUN | toolchain Go não está instalado no ambiente de empacotamento |
| Validação visual na VM | NOT RUN | requer a instalação do pacote gerado |

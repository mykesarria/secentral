# Interação dos gráficos e layout de filtros — 2026-07-29

## Escopo

Este patch melhora a inspeção dos gráficos de linha do Dashboard e de
Conexões sem alterar dimensões, ordem dos cartões, frequência de coleta ou
identidade visual validada.

## Alterações

- tooltips selecionam a amostra mais próxima no eixo X e não exigem contato
  exato com o traço;
- pontos invisíveis possuem uma área de acerto maior, com marcador exibido
  somente durante o hover;
- as legendas de Tráfego, I/O, Bloqueados × Permitidos, Protocolos e Direção
  ocultam e restauram séries individualmente;
- o estado das séries de Conexões sobrevive à reconstrução causada pela troca
  entre tempo real e histórico;
- a legenda de Estados TCP usa uma coluna `max-content`, reservando somente a
  largura necessária para rótulos e valores;
- a barra de filtros usa uma faixa flexível em desktop e duas colunas nas
  larguras menores, mantendo as ações agrupadas e dentro da tela;
- as regras CSS históricas protegidas pela paridade foram mantidas e as
  melhorias entram por seletores aditivos da tela Vue.

## Compatibilidade

- `/app/` continua sendo a interface Vue de produção;
- `/dashboard` permanece byte a byte como fallback histórico;
- nenhuma API, consulta SQLite, filtro ou regra de firewall foi alterada;
- Chart.js continua carregado pelo mecanismo existente, sem nova dependência.

## Validação

Resultados obtidos neste patch:

- `PASS` — `npm run typecheck`;
- `PASS` — `npm run build`;
- `PASS` — paridade das 13 telas Vue promovidas e do mockup nativo;
- `PASS` — extração em diretório temporário, `npm ci` e novo build de produção;
- `PASS` — análise sintática dos scripts Bash;
- `PASS` — harness do instalador para descoberta de Go, retries e fail-fast;
- `PASS` — as duas cópias do fallback mantiveram o SHA-256
  `03e053e011d5e774fa49bdc1b037bb7f10a018f454d0fedbee34fa7721cf14aa`.

`go test -race ./...` e `go vet ./...` não foram executados neste ambiente
porque ele não possui uma instalação local do Go. O patch não altera arquivos
Go; esses testes continuam obrigatórios no build da VM e no fluxo integral de
`scripts/verify.sh`.

# Análise e paginação de Conexões — 2026-07-29

## Resultado

A tela Vue de Conexões passou a apresentar quatro cartões analíticos compactos,
na ordem:

1. Protocolos — linhas para TCP, UDP e outros;
2. Direção — linhas para entrada, saída e outras;
3. Estados TCP — gráfico de rosca;
4. Top Conexões — cinco destinos por subpágina.

A grade usa quatro colunas em telas largas, duas em larguras intermediárias e
uma em dispositivos menores. O aviso técnico sobre respostas DNS sem fluxo
conntrack foi removido da interface.

## Dados e suavidade

Os dois gráficos de linhas preservam o polling de conntrack em 3 segundos e a
animação já validada no Dashboard:

- janela de 480 pontos;
- deslocamento a cada 125 ms;
- interpolação quadrática;
- desfoque simétrico de sete pontos.

Em períodos fechados, o endpoint `GET /api/connections/timeline` continua
agregando 60 intervalos sobre todo o histórico filtrado. Ele agora também
retorna o Top 25 calculado diretamente no SQLite, sem o limite de apresentação
da tabela. O domínio normalizado é a chave preferencial; quando não existe
correlação DNS, o agrupamento usa o IP remoto.

## Paginação

As opções 50, 100, 250 e 500 agora são tamanhos de página. A tabela oferece:

- primeira página;
- página anterior;
- páginas numeradas com reticências;
- próxima página;
- última página.

Filtros, período, ordenação e tamanho de página retornam a navegação para o
início. A exportação CSV permanece baseada em todo o resultado filtrado e não
apenas na página visível.

## Cobertura adicionada

- contrato de API para `top_connections`;
- encaminhamento dos mesmos filtros temporais ao ranking;
- agregação SQLite ordenada por quantidade e depois por tráfego;
- fixture com 10.001 registros para confirmar que o ranking não herda o corte
  da tabela;
- invariantes de integração para os três canvas, Top Conexões, paginação e
  remoção do aviso técnico.

## Validação executada

| Verificação | Estado | Resultado |
| --- | --- | --- |
| Paridade Vue/fallback | PASS | 13 telas promovidas, uma nativa adicional e zero telas legadas na composição |
| Type-check Vue | PASS | `vue-tsc --noEmit` |
| Build Vite | PASS | bundle de produção regenerado |
| Build limpo do pacote | PASS | `npm ci` e `npm run build` em extração sem `node_modules` |
| Fallback clássico | PASS | as duas cópias mantiveram o mesmo SHA-256 |
| SQL do Top Conexões | PASS | domínio normalizado, fallback por IP, contagem e tráfego |
| Sintaxe Bash | PASS | instalador, verificador, doctor e teste do instalador |
| Formatação/sintaxe Go alterada | PASS | formatter Go compatível executado e conferido |
| `go test -race ./...` e `go vet ./...` | NOT RUN | toolchain Go ausente no ambiente de empacotamento |
| Validação visual na VM | NOT RUN | requer instalação do pacote gerado |

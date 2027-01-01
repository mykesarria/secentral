# Migração nativa da tela de Conexões — 2026-07-28

## Escopo

Primeira promoção tela a tela do frontend: Conexões saiu da geração literal e
passou a ser importada de `webui/src/features/connections`.

O fallback `/dashboard` permanece uma cópia byte a byte do HTML validado. Em
`/app`, somente o CSS e o JavaScript clássicos de Conexões são retirados para
que não existam dois pollings ou dois controladores sobre o mesmo DOM.

## Resultado automatizado

| Verificação | Estado |
|---|---|
| sincronização: 12 telas legadas + 1 nativa | PASS |
| paridade do fallback, layout, overlays e telas legadas | PASS |
| ausência de handlers HTML inline em Conexões nativa | PASS |
| TypeScript/Vue (`vue-tsc --noEmit`) | PASS |
| build Vite de produção | PASS |
| preview Vite: `/app/`, `/app/index.html`, `/app/connections` e assets | PASS — HTTP 200 |
| preservação dos 53 IDs e 113 regras CSS existentes | PASS |
| isolamento: runtime clássico sem CSS/JavaScript de Conexões | PASS |
| sintaxe dos scripts Bash | PASS |
| teste fail-fast/retries do instalador | PASS |
| suíte Go | SKIP — toolchain Go indisponível no workspace |

## Responsabilidade da tela

- `ConnectionsView.vue`: elementos e eventos Vue;
- `useConnections.ts`: polling, estado, filtros, gráfico, detalhes, bloqueio,
  exportação e feedback;
- `connections.api.ts`: API de conexões, DNS/RPZ e firewall;
- `connections.utils.ts`: normalização e apresentação;
- `connections.css`: estilos isolados;
- `types.ts`: contratos.

Os campos experimentais de processo continuam aceitos e normalizados, mas
permanecem fora da tabela, detalhes, busca e CSV.

## Roteiro mínimo para a VM

1. Abrir `/app` e entrar em **Conexões**.
2. Confirmar atualização a cada 3 segundos, pausa e retomada.
3. Alternar **Mostrar conexões locais** e conferir contador/estatísticas.
4. Exercitar busca, filtros, ordenação, limite e períodos históricos.
5. Abrir **Detalhes** em Host e, quando possível, Gateway.
6. Abrir **Bloquear** e conferir alinhamento, estado `Aplicando...` e proteção
   contra cliques repetidos.
7. Exportar CSV e conferir que contém todas as linhas filtradas.
8. Comparar visualmente com `/dashboard`, que deve continuar funcional.

## Validação na VM

A tela de Conexões foi validada pelo usuário na VM sem perda funcional ou
visual. O único erro observado no console pertencia ao carregamento de
overrides da tela DNS e foi tratado em um patch separado.

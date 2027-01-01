# Migração nativa da tela de DNS — 2026-07-28

## Escopo

Quarta promoção tela a tela do frontend: DNS saiu da geração literal e passou a
ser importado de `webui/src/features/dns`.

O fallback `/dashboard` permanece uma cópia byte a byte do HTML validado. Em
`/app`, as funções clássicas de status, métricas, cache, serviço, upstream,
blocklists e overrides DNS são retiradas.

## Resultado automatizado

| Verificação | Estado |
|---|---|
| sincronização: 9 telas legadas + 4 nativas | PASS |
| paridade do fallback, layout, overlays e telas legadas | PASS |
| preservação dos 28 IDs estáticos da tela DNS | PASS |
| ausência de IDs estáticos duplicados na feature nativa | PASS |
| ausência de handlers HTML inline em DNS nativo | PASS |
| ausência das funções e do timer DNS clássicos no runtime | PASS |
| independência de `blocklistData`/`renderDNSListsFromAPI()` | PASS |
| TypeScript/Vue (`vue-tsc --noEmit`) | PASS |
| build Vite de produção | PASS |
| preview Vite: `/app/`, `/app/index.html`, `/app/dns` e asset JS | PASS — HTTP 200 |
| cópia incorporada do fallback igual à fonte | PASS — SHA-256 `03e053e011d5e774fa49bdc1b037bb7f10a018f454d0fedbee34fa7721cf14aa` |
| sintaxe do runtime JavaScript e scripts Bash | PASS |
| teste fail-fast/retries do instalador | PASS |
| suíte Go, race detector e vet | SKIP — toolchain Go indisponível no workspace |
| operações reais do Unbound/RPZ e validação visual | NOT RUN — reservadas para a VM |

## Responsabilidade da tela

- `DnsView.vue`: abas, indicadores, cache, formulários e listas;
- `useDns.ts`: lifecycle, atualização de 15 s, ações e feedback;
- `dns.api.ts`: status, métricas, cache, upstream, overrides e blocklists;
- `dns.utils.ts`: normalização, estado visual, números e tempo relativo;
- `dns.css`: estilos isolados e responsividade;
- `types.ts`: contratos.

## Preservação e melhorias defensivas

- as três abas e todos os controles do HTML original foram mantidos;
- Start/Stop preservam a semântica do estado systemd, inclusive `masked`;
- Reload e Sincronizar continuam reconstruindo a RPZ agregada;
- cache permanece limitado a 25 domínios únicos;
- configuração Quad9/Cloudflare/custom continua disponível;
- whitelist, blacklist e inclusão de URL permanecem funcionais;
- respostas `null` de overrides não quebram a interface;
- requisições repetidas ficam bloqueadas durante ações lentas;
- DNS busca apenas `category=dns` e não depende do estado da tela Blocklists;
- polling existe somente enquanto a tela está ativa.

## Roteiro mínimo para a VM

1. Comparar as abas de `/app` e `/dashboard`.
2. Testar Start, Stop e Reload do Unbound.
3. Aguardar o ciclo de 15 s e conferir métricas, cache e ponto lateral.
4. Salvar cada perfil DoT e um perfil personalizado.
5. Adicionar/toggle/atualizar uma lista DNS.
6. Adicionar/remover overrides e sincronizar a RPZ.
7. Alternar entre DNS e Blocklists e verificar o console.
8. Repetir ações em hardware lento para conferir os bloqueios de reenvio.

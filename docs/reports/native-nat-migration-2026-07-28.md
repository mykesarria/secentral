# Migração nativa da tela de NAT — 2026-07-28

## Escopo

Terceira promoção tela a tela do frontend: NAT saiu da geração literal e passou
a ser importado de `webui/src/features/nat`.

O fallback `/dashboard` permanece uma cópia byte a byte do HTML validado. Em
`/app`, as funções clássicas de NAT são retiradas. O modal funcional da página
foi promovido, enquanto o segundo `nat-modal` histórico e inalcançável foi
retirado dos overlays apenas na composição Vue.

## Resultado automatizado

| Verificação | Estado |
|---|---|
| sincronização: 10 telas legadas + 3 nativas | PASS |
| paridade do fallback, layout, overlays e telas legadas | PASS |
| preservação dos 15 IDs únicos da tela/modal funcional | PASS |
| ausência de IDs estáticos duplicados na feature nativa | PASS |
| ausência de handlers HTML inline em NAT nativo | PASS |
| ausência das funções clássicas de NAT no runtime | PASS |
| ausência do `nat-modal` obsoleto nos overlays gerados | PASS |
| TypeScript/Vue (`vue-tsc --noEmit`) | PASS |
| build Vite de produção | PASS |
| preview Vite: `/app/`, `/app/index.html`, `/app/nat` e asset JS | PASS — HTTP 200 |
| cópia incorporada do fallback igual à fonte | PASS — SHA-256 `03e053e011d5e774fa49bdc1b037bb7f10a018f454d0fedbee34fa7721cf14aa` |
| sintaxe do runtime JavaScript e scripts Bash | PASS |
| teste fail-fast/retries do instalador | PASS |
| suíte Go, race detector e vet | SKIP — toolchain Go indisponível no workspace |
| operações contra nftables real e validação visual | NOT RUN — acumuladas para a rodada na VM |

## Responsabilidade da tela

- `NatView.vue`: indicadores, estado vazio, tabela e modal;
- `useNat.ts`: lifecycle, carregamento, criação, toggle, exclusão e feedback;
- `nat.api.ts`: endpoints HTTP e erros por campo;
- `nat.utils.ts`: normalização e resumo de protocolos;
- `nat.css`: estilos isolados e responsividade;
- `types.ts`: contratos.

## Preservação e melhorias defensivas

- indicadores, ilustração vazia, tabela e formulário foram mantidos;
- TCP/UDP, interface WAN, portas e IPv4 interno preservam o contrato da API;
- criação, toggle e exclusão continuam reaplicando NAT pelo backend;
- não foi inventada edição, pois esse endpoint ainda não existe;
- valores permanecem `—` até a primeira resposta;
- respostas `rules: null` são normalizadas;
- erros `422` aparecem no modal;
- ações repetidas ficam bloqueadas durante requisições;
- tabela e formulário se adaptam a telas estreitas;
- a duplicação histórica de `nat-modal` não existe no `/app`.

## Roteiro mínimo para a VM

1. Abrir `/app` e entrar em **NAT**.
2. Comparar indicadores, estado vazio e tabela com `/dashboard`.
3. Criar regras TCP e UDP e conferir o DNAT no nftables.
4. Testar interface, porta e IPv4 inválidos.
5. Habilitar, desabilitar e excluir regras.
6. Confirmar que existe apenas um `nat-modal` no DOM de `/app`.
7. Repetir ações em hardware lento e observar o bloqueio contra envio duplo.

A validação visual de Firewall também permanece adiada para essa rodada
acumulada, conforme decisão do usuário.

# Migração nativa da tela de Firewall — 2026-07-28

## Escopo

Segunda promoção tela a tela do frontend: Firewall saiu da geração literal e
passou a ser importado de `webui/src/features/firewall`.

O fallback `/dashboard` permanece uma cópia byte a byte do HTML validado. Em
`/app`, os controladores clássicos de Firewall são retirados. O modal de regras,
antes global, também é retirado dos overlays de compatibilidade e passa a
pertencer à feature nativa.

## Resultado automatizado

| Verificação | Estado |
|---|---|
| sincronização: 11 telas legadas + 2 nativas | PASS |
| paridade do fallback, layout, overlays e telas legadas | PASS |
| preservação dos 17 IDs da tela e do modal | PASS |
| ausência de handlers HTML inline em Firewall nativo | PASS |
| ausência dos controladores clássicos de Firewall no runtime | PASS |
| ausência de `rule-modal` nos overlays gerados | PASS |
| TypeScript/Vue (`vue-tsc --noEmit`) | PASS |
| build Vite de produção | PASS |
| preview Vite: `/app/`, `/app/index.html`, `/app/firewall` e asset JS | PASS — HTTP 200 |
| cópia incorporada do fallback igual à fonte | PASS — SHA-256 `03e053e011d5e774fa49bdc1b037bb7f10a018f454d0fedbee34fa7721cf14aa` |
| sintaxe do runtime JavaScript e scripts Bash | PASS |
| teste fail-fast/retries do instalador | PASS |
| suíte Go, race detector e vet | SKIP — toolchain Go indisponível no workspace |
| teste visual e operações contra nftables real | NOT RUN — requer validação na VM |

## Responsabilidade da tela

- `FirewallView.vue`: marcação declarativa, tabela e modal;
- `useFirewall.ts`: estado, busca, lifecycle, CRUD, aplicação e feedback;
- `firewall.api.ts`: endpoints HTTP e erros por campo;
- `firewall.utils.ts`: normalização, busca e payloads completos;
- `firewall.css`: estilos isolados e responsividade;
- `types.ts`: contratos.

## Preservação e melhorias defensivas

- as três chains e políticas apresentadas foram mantidas;
- contadores, busca, criação, edição, toggle, exclusão e aplicação foram
  preservados;
- métricas sem API continuam mostrando `—`, sem dados fictícios;
- prioridade, habilitação e porta de origem são preservadas durante edição;
- listas de portas são normalizadas antes do envio;
- erros de validação `422` mostram os campos devolvidos pela API;
- ações repetidas ficam bloqueadas durante requisições;
- regras com `system_match`, que o backend já protege, exibem controles
  desabilitados em vez de falhar apenas depois do clique.

## Roteiro mínimo para a VM

1. Abrir `/app` e entrar em **Firewall**.
2. Comparar as chains Entrada, Encaminhamento e Saída com `/dashboard`.
3. Criar, editar, habilitar/desabilitar e excluir uma regra.
4. Testar busca por nome, IP, porta e protocolo.
5. Executar **Aplicar agora** e conferir o ruleset do nftables.
6. Confirmar que regras estruturais não permitem alteração ou exclusão.
7. Forçar um erro de validação e conferir a mensagem no modal.
8. Repetir ações em hardware lento e confirmar que não há envio duplicado.

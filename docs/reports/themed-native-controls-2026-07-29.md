# Controles e diálogos tematizados — 2026-07-29

## Escopo

Continuação incremental do patch de controles de Conexões. A política agora
vale para todas as features de `/app`: nenhuma lista expansível, calendário,
confirmação ou formulário flutuante deve herdar o tema do navegador.

O patch não altera cards, grids, dimensões gerais nem a identidade visual das
telas. O fallback histórico em `/dashboard` permanece intacto.

## Mudanças

- 12 elementos `<select>` substituídos por `UiSelect.vue`;
- Perfil de Upstream de DNS tematizado;
- seletores de Firewall, NAT, IDS/IPS, Logs, Configurações e Tetragon
  tematizados;
- confirmações nativas de DNS, Firewall, NAT e Blocklists substituídas por
  `UiConfirmDialog.vue`;
- quatro prompts do cadastro de Blocklists substituídos por um formulário Vue;
- navegação por mouse e teclado, fechamento com Escape e reposicionamento dos
  painéis preservados;
- verificação automática global contra o retorno de controles e janelas
  nativas nas features.

## Arquivos compartilhados

| Arquivo | Responsabilidade |
|---|---|
| `UiSelect.vue` | gatilho, lista, teclado, seleção e painel tematizado |
| `UiDateTimePicker.vue` | período personalizado de Conexões |
| `UiConfirmDialog.vue` | confirmação tematizada e controle de foco |
| `useConfirmDialog.ts` | resultado assíncrono de confirmar/cancelar |
| `floating.ts` | posicionamento dos painéis elevados |

## Validação

| Verificação | Estado |
|---|---|
| `npm run check:parity` | PASS |
| `npm run typecheck` | PASS |
| `<select>` nas features Vue | 0 |
| `alert`/`confirm`/`prompt` nas features Vue | 0 |
| pickers e diálogos HTML nativos nas features Vue | 0 |
| fallback histórico inalterado | PASS |
| `npm run build` | PASS |
| preview `/app`, DNS, Firewall, NAT, Blocklists e Tetragon | PASS — HTTP 200 |
| teste visual e funcional na VM | PENDENTE |

O teste na VM deve cobrir o Perfil de Upstream, os modais de Firewall e NAT,
os filtros de Logs/IDS/Tetragon, o cadastro de Blocklists e as confirmações de
remoção ou parada de serviço.

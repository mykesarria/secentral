# Controles tematizados de Conexões — 2026-07-28

## Escopo

Patch isolado sobre a versão 14 restaurada. Substitui somente os controles
nativos dependentes do navegador na tela de Conexões:

- protocolo;
- direção;
- estado TCP;
- período;
- ordenação;
- limite de linhas;
- data e hora inicial;
- data e hora final.

Não reaplica a identidade visual global, alterações de cards ou estilos das
versões 15 e 16.

## Implementação

- `UiSelect.vue`: lista elevada com tema do SECENTRAL, mouse e teclado;
- `UiDateTimePicker.vue`: calendário, digitação e horário com segundos;
- `floating.ts`: posicionamento fixo, adaptativo e protegido contra recorte;
- contratos e valores históricos preservados;
- CSS encapsulado nos próprios componentes;
- uso restrito a `ConnectionsView.vue`;
- verificador de paridade impede a volta de `<select>` e
  `datetime-local` nessa tela.

## Validação

| Verificação | Estado |
|---|---|
| `npm run check:parity` | PASS |
| `npm run typecheck` | PASS |
| `npm run build` | PASS |
| seis listas sem `<select>` nativo | PASS |
| dois campos sem `datetime-local` nativo | PASS |
| fallback histórico inalterado | PASS |
| teste visual e funcional na VM | NOT RUN |

O teste na VM deve confirmar abertura acima e abaixo, rolagem,
redimensionamento, navegação por teclado, digitação manual e aplicação do
período personalizado.

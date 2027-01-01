# Interface web

Todas as telas da interface administrativa `/app` são features Vue mantidas
manualmente em `src/features`. O antigo dashboard HTML foi removido da
superfície de produção: `/dashboard` e `/dashboard.html` não são rotas válidas.
O conteúdo em `legacy/` existe somente como fixture histórico para migração,
paridade e extração de referências visuais; ele não é incorporado como painel.

## Onde editar

| Área | Fonte |
|---|---|
| telas Vue | `src/features/<domínio>` |
| transporte HTTP comum | `src/shared/api` |
| contratos entre features | `src/shared/contracts` |
| comportamento visual comum | `src/shared/ui` |
| fixtures históricos | `legacy/*.html` |
| login servido | `../cmd/manager/web/login.html` e `login.js` |
| geração e paridade | `tools` |

Não edite manualmente:

- `src/generated`;
- `public/generated`;
- `index.html`;
- `../cmd/manager/web/app`.

Esses caminhos são recriados por sincronização ou build. O sincronizador remove
explicitamente qualquer `../cmd/manager/web/dashboard.html` ou
`public/generated/legacy-dashboard.js` residual; uma build futura não deve
reintroduzir o dashboard antigo.

## Estado estrutural

- 13 telas históricas promovidas para `src/features`;
- Blocklists IP incorporada como subguia do Firewall, sem página própria na
  navegação;
- regras do Firewall com família explícita IPv4 + IPv6, somente IPv4 ou somente
  IPv6, e bloqueio rápido IPv6 a partir de Conexões;
- zero componentes em `src/generated/pages`;
- uma tela nativa exclusiva: Tetragon;
- sidebar, topbar, estilos-base e composição ainda gerados;
- nenhum runtime de dashboard clássico carregado pela SPA;
- fixtures históricos mantidos fora da superfície servida.

Telas marcadas como `partial` ou `mockup` continuam incompletas mesmo sendo
componentes Vue definitivos. A migração de ownership não substitui a futura
implementação dos serviços reais.

## Fluxo

```mermaid
flowchart TD
    Legacy["legacy/*.html<br/>fixture não servido"] --> Sync["sync:legacy"]
    Features["src/features<br/>13 páginas + painel Blocklists"] --> Compose["DashboardApp"]
    Sync --> Shell["layout, estilos e manifestos"]
    Sync --> Purge["remove artefatos de dashboard legado"]
    Shell --> Compose
    Compose --> Parity["check:parity"]
    Legacy --> Parity
    Parity --> Build["vue-tsc + Vite"]
    Build --> App["cmd/manager/web/app"]
    App --> Security["check-auth-panel-hardening"]
    Purge --> Security
```

## Desenvolvimento

Use Node.js 22 LTS:

```bash
npm ci
npm run dev
```

O Vite atende em `127.0.0.1:5173` e encaminha `/api` para
`127.0.0.1:1699`.

Se aparecer `vite: not found`, execute `npm ci` neste diretório.

## Comandos

| Comando | Resultado |
|---|---|
| `npm run sync:legacy` | recompõe shell, estilos e manifesto, gera zero páginas e remove artefatos legados servidos |
| `npm run check:parity` | verifica ownership, IDs, CSS, scripts, fixtures e composição |
| `npm run typecheck` | sincroniza, verifica paridade e executa `vue-tsc` |
| `npm run build` | valida e gera o bundle de produção |
| `npm run dev` | valida e inicia o Vite |
| `npm run check:functional-contracts` | verifica contratos funcionais em fontes e bundle |
| `npm run test:behavior:browser:required` | executa cliques, HTTP e lifecycle em Chromium |
| `npm run test:behavior` | executa toda a suíte funcional |

## Convenções

- `*View.vue` contém marcação e bindings;
- `use*.ts` concentra estado, timers e lifecycle;
- `*.api.ts` concentra HTTP e tradução de erros;
- `*.utils.ts` concentra normalização e apresentação;
- `*.mock.ts` contém somente amostras explicitamente fictícias;
- `types.ts` contém contratos do domínio;
- `*.css` pertence à própria tela.

Nem toda feature precisa de todos esses arquivos. Evite abstrações sem um
limite de responsabilidade real.

Os componentes em `src/shared/ui` substituem superfícies dependentes do tema
do navegador:

- `UiSelect.vue` é obrigatório para listas expansíveis nas features Vue;
- `UiDateTimePicker.vue` fornece data e hora tematizadas em Conexões;
- `UiConfirmDialog.vue` e `useConfirmDialog.ts` fornecem confirmações
  tematizadas;
- formulários que antes dependiam de `prompt()` devem pertencer à própria
  feature, como o cadastro de Blocklists IP dentro do Firewall.

Os estilos permanecem encapsulados nos próprios componentes; não importe uma
folha de identidade visual global para utilizá-los. `check:parity` rejeita
`<select>`, pickers nativos de data/hora, `<dialog>`, popovers HTML e chamadas
a `alert()`, `confirm()` ou `prompt()` dentro de `src/features`.

A navegação ainda usa `data-page`, IDs `page-<nome>` e classe `active`. O
Tetragon é inserido entre IDS/IPS e Interfaces pelo componente
`TetragonNavItem.vue`; não use `Teleport` para esse item.

Detalhes, estados por tela e regras de paridade:
[arquitetura do frontend](../docs/architecture/frontend.md).

## Temas visuais

O frontend possui um contrato tokenizado em `src/app/theme-tokens.css` e três temas:

- `modern-dark` — padrão moderno escuro;
- `modern-light` — variante clara Fluent, com contraste e gráficos próprios;
- `classic-dark` — identidade clássica do SECENTRAL.

A escolha pode ser feita em **Config → Geral → Aparência** e é persistida no navegador. A mesma seção oferece efeitos automáticos ou reduzidos; a opção reduzida remove Acrylic, luz responsiva ao ponteiro e movimento sem trocar a paleta. Componentes compartilhados usam `src/app/design-system.css`; gráficos em canvas usam `src/shared/theme/chartTheme.ts`.

O bootstrap grava `data-theme` e `data-effects` antes do carregamento da SPA para evitar troca visível de paleta. O guia visual versionado está em [identidade Fluent / WinUI 3](../docs/design/secentral-identidade-visual-fluent-design.html).

Validação:

```bash
npm run check:theme-system
npm run typecheck
npm run build
python3 ../scripts/check-auth-panel-hardening.py
```

## Verificação funcional

A suíte em `tools/behavior` não compara aparência. Ela valida montagem e
desmontagem, polling, botões, métodos, payloads, loading, sucesso, erro, filtros,
paginação e exportação. Não adiciona dependências npm; a etapa real requer
Chromium ou Google Chrome. Consulte
[verificador funcional do frontend](../docs/testing/frontend-functional-verifier.md).

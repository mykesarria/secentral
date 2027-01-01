# Tema Clássico R3 — sidebar e ritmo vertical

## Referências recebidas

- `image(34).png`: Dashboard em viewport estreito.
- `image(35).png`: IDS/IPS com elementos verticais excessivamente próximos.
- `image(36).png`: Firewall com separações verticais mais largas que o restante do sistema.

## Correções aplicadas

### Sidebar clássica

Os itens de navegação do shell Vue são elementos `button`. No tema clássico eles não recebiam um reset de aparência, permitindo que o Firefox aplicasse a superfície cinza nativa do botão sobre a sidebar.

Foi adicionado um reset restrito a `classic-dark` para `.app-nav-button`, mantendo:

- fundo original da sidebar (`--bg1`);
- fundo azul clássico do item ativo;
- cores dos ícones e indicadores de estado;
- barra azul lateral do item selecionado.

### IDS/IPS

A regra compartilhada `.page.active` tinha especificidade maior que `.ids-page`, forçando `display: block` e anulando o `gap` vertical já projetado para o módulo.

No tema clássico, `.page.ids-page.active` agora usa layout flexível em coluna e ritmo vertical de `10px`. O mesmo ritmo foi aplicado ao painel ativo e à grade de visão geral. A margem duplicada após a faixa de estatísticas foi removida e o contêiner vazio de avisos não gera espaço extra.

### Firewall

As separações independentes de `12px` entre abas, resumo nftables, alertas, estatísticas, chains, toolbar e erro de carregamento foram normalizadas para `10px`, sem alterar dimensões internas, conteúdo ou alinhamento horizontal.

## Escopo preservado

A única alteração em `webui/src` em relação à R2 é:

- `webui/src/app/classic-theme.css`

Os arquivos Vue, TypeScript, APIs, composables, rotas e componentes de Firewall e IDS/IPS permanecem com os mesmos hashes da R2. O bloco operacional do nftables não foi alterado.

## Validação automatizada

- `npm run check:theme-system`: aprovado;
- `npm run check:parity`: aprovado;
- `npm run check:local-runtime`: aprovado;
- `npm run typecheck`: aprovado;
- `npm run build`: aprovado;
- divisão assíncrona: 10 chunks de páginas, aprovada.

A captura visual completa do runtime não pôde ser repetida no navegador headless deste contêiner porque o Chromium não conseguiu acessar o servidor local. A alteração foi validada por compilação, inspeção do CSS produzido e comparação de hashes. Recomenda-se a conferência final no mesmo Firefox/viewport usado nas imagens recebidas.

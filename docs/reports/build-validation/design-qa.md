# Design QA — identidade visual tokenizada

## Source visual truth

- `/mnt/data/image(32).png`
- `/mnt/data/image(33).png`
- tema original em `/mnt/data/secentral-dev-0-1-0.tar.xz`

As imagens são referências de linguagem visual, não layouts a serem clonados. O SECENTRAL preserva sua arquitetura, densidade e conteúdo próprios.

## Implementação avaliada

- `docs/reports/theme-rebuild/dashboard-updates-modern.png`
- `docs/reports/theme-rebuild/firewall-modern.png`
- `docs/reports/theme-rebuild/firewall-classic.png`
- `docs/reports/theme-rebuild/settings-modern.png`
- `docs/reports/theme-rebuild/modern-theme-contact-sheet.png`

## Viewports e normalização

- referências: 1024 × 768 px, densidade 1x;
- Dashboard implementado: 1648 × 900 px, densidade 1x;
- Firewall implementado: 1648 × 900 px, densidade 1x;
- Config implementada: 1440 × 900 px, densidade 1x;
- comparação normalizada em `reference-comparison.png` com miniaturas de até 760 × 480 px.

O viewport não foi igualado porque as referências são moodboards e não representam o layout funcional do SECENTRAL. A comparação foi feita por hierarquia, cor, profundidade, botões, superfícies e densidade visual.

## Estado avaliado

- tema moderno escuro;
- tema clássico escuro;
- Dashboard com backend indisponível e estado de erro real;
- Firewall sem Net-Daemon, exibindo indisponibilidade real;
- Config Geral com seletor de aparência;
- dez rotas assíncronas do sistema.

## Full-view comparison evidence

`docs/reports/theme-rebuild/reference-comparison.png`

A implementação reproduz os princípios centrais das referências:

- fundo predominantemente preto;
- superfícies discretas e bem separadas;
- ação principal com cor e profundidade;
- botões secundários reconhecíveis sem competir;
- gráficos no plano mais escuro;
- tabelas com cabeçalho separado;
- cores semânticas preservadas;
- ausência de textura metálica e neon excessivo.

## Focused region evidence

### Botões e hierarquia

`dashboard-updates-modern.png` e `firewall-modern.png`

- ação principal possui gradiente, iluminação superior e sombra;
- ação secundária possui superfície própria e menor ênfase;
- tags permanecem compactas e não parecem botões;
- ações destrutivas e estados de erro continuam vermelhos.

### Tema alternável

`settings-modern.png` e `theme-switch-qa.json`

- Config apresenta tema moderno e clássico;
- a escolha atualiza `data-theme`;
- a preferência persiste em `localStorage`;
- os componentes são remontados para atualizar gráficos em canvas.

### Consistência entre telas

`modern-theme-contact-sheet.png`

- as dez telas usam a mesma base de superfícies, linhas, botões e estados;
- IDS/IPS e Tetragon mantêm seus pontos focais especiais;
- Dashboard, Firewall, NAT, DNS, Rede e Config não apresentam estilos isolados conflitantes.

## Required fidelity surfaces

### Fonts and typography

- famílias Inter/Open Sans e JetBrains Mono preservadas;
- pesos e hierarquia textual mantidos;
- números técnicos continuam monoespaçados;
- nenhuma alteração provocou truncamento ou mudança de densidade relevante.

### Spacing and layout rhythm

- layouts e dimensões funcionais preservados;
- espaçamento continua pertencendo às telas;
- tema altera somente planos, profundidade e estados;
- sidebar e topbar permanecem alinhadas em todas as rotas.

### Colors and visual tokens

- dois temas implementam o mesmo contrato;
- preto e azul-petróleo substituem cinzas neutros;
- azul principal foi modernizado;
- verde, âmbar e vermelho seguem significado operacional;
- oito pares críticos passaram pelo limite de 4,5:1.

### Image quality and asset fidelity

- não existem imagens decorativas substituídas por CSS art;
- ícones existentes permanecem da biblioteca do produto;
- referências foram usadas apenas como direção visual.

### Copy and content

- nenhum texto funcional foi removido;
- foi adicionada somente a seção Aparência em Config;
- opções de tema explicam claramente moderno e clássico.

## Comparison history

### Iteração anterior

Problemas observados:

- azul com aparência antiga;
- botões principais chapados;
- botões e tags visualmente próximos;
- cinza neutro em gráficos e superfícies;
- dificuldade de retornar à identidade inicial.

### Correções aplicadas

- contrato de tokens independente das telas;
- tema moderno e clássico;
- botões com iluminação, sombra e estados táteis;
- cores semânticas separadas de cores de ação;
- gráficos vinculados ao tema;
- cabeçalhos de tabela em plano próprio;
- seletor de tema na Config.

### Evidência pós-correção

- `reference-comparison.png`
- `modern-theme-contact-sheet.png`
- `theme-switch-qa.json`

## Findings

Não foram encontrados problemas P0, P1 ou P2 na comparação atual.

### P3 — validar densidade com dados reais

Quando Dashboard, Conexões e tabelas receberem grande volume de dados reais na VM Gateway, pode ser necessário ajustar localmente opacidade de grades, tooltips e contraste de linhas selecionadas. Isso não bloqueia esta entrega.

## Primary interactions tested

- navegação pelas dez rotas;
- seleção do tema clássico na Config;
- retorno ao tema moderno;
- persistência da preferência;
- montagem dos gráficos após mudança de tema;
- estados principal, padrão, ghost e semânticos;
- estados de erro sem backend;
- console e exceções JavaScript.

## Console errors checked

Nenhuma exceção JavaScript. As respostas `/api/` com falha foram esperadas porque Manager e Net-Daemon não estavam ativos na prévia.

## final result: passed

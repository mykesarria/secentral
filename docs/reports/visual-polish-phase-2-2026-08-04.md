# SECENTRAL — Polimento visual e padronização — Fase 2

Data: 2026-08-04

## Objetivo

Padronizar a identidade visual do SECENTRAL usando as telas IDS/IPS e Tetragon como referência de acabamento, sem redesenhar fluxos, aumentar componentes ou alterar a organização funcional das páginas.

## Base visual global

Foi criada a camada `webui/src/app/design-system.css`, carregada depois dos estilos históricos para centralizar:

- superfícies e níveis de elevação;
- intensidade de sombras e brilhos;
- bordas suaves e raios;
- botões primários, secundários e destrutivos;
- campos, tabelas, tags e estados de foco;
- modais, confirmações e toasts;
- estados de carregamento, vazio, aviso, erro e indisponibilidade;
- ritmo de espaçamento das páginas;
- tempos e curvas de interação;
- comportamento para `prefers-reduced-motion`;
- ajustes responsivos para larguras menores.

A arquitetura e as dimensões particulares das telas foram preservadas.

## Sidebar

A sidebar branca era causada pelo comportamento visual nativo dos novos elementos `button` usados após a migração da navegação para o shell Vue.

Correções:

- `appearance: none` e fundo transparente explícito;
- fundo escuro aplicado ao shell e aos estados dos itens;
- hover discreto, sem cartões brancos;
- item ativo com profundidade azul/ciano e indicador lateral;
- ícones e textos usando a mesma hierarquia cromática do restante do sistema;
- foco de teclado visível;
- estados dos serviços continuam derivados do shell, sem assumir saúde antes da API responder.

## Firewall

O cabeçalho nftables deixou de utilizar apresentação otimista ou informação fixa. Foi criado o fluxo:

`FirewallView -> Manager API -> IPC -> Net-Daemon -> kernel/nftables`

O endpoint `GET /api/firewall/status` retorna:

- existência real da tabela `inet secentral`;
- versão real do executável `nft` consultada pelo Net-Daemon;
- backend utilizado;
- modo Host ou Gateway;
- quantidade de políticas do último conjunto aplicado com sucesso;
- horário da última aplicação;
- estado explícito de modo seguro quando uma verificação de conectividade falha.

Uma falha do Net-Daemon produz estado `unknown`, nunca sucesso presumido.

O card, estatísticas, filtros, tabela, ações, estados vazios, erros e modal foram aproximados do padrão visual de IDS/IPS e Tetragon.

## Telas padronizadas

- Dashboard
- Firewall
- NAT
- Conexões
- DNS
- Configurações
- Rede: Interfaces, Gateways, Rotas, DHCP e Dispositivos

Foram mantidos os layouts e conteúdos próprios. A padronização foi aplicada a superfícies, espaçamento, controles, tabelas, estados, modais e feedback de interação.

## Movimento e acessibilidade

- `MotionConfig` global mantido com curva comum;
- transição curta entre páginas;
- animação de inserção/remoção de regras e conexões;
- entrada/saída do período personalizado;
- feedback de hover, clique e foco consistente;
- animações limitadas principalmente a `opacity` e `transform`;
- animações contínuas decorativas removidas dos estados operacionais;
- `prefers-reduced-motion` respeitado globalmente;
- foco visível para navegação por teclado.

## Carregamento assíncrono preservado

A separação por página da fase anterior continua ativa. O build gerou dez chunks de tela e um entrypoint de aproximadamente 104 KB, sem retorno ao bundle monolítico.

## Validações executadas

- `vue-tsc --noEmit`: aprovado;
- paridade das telas: aprovada;
- runtime sem CDN: aprovado;
- build Vite de produção: aprovado;
- 484 módulos transformados;
- 10 chunks assíncronos de página: aprovados;
- entrypoint abaixo de 250 KB: aprovado;
- sintaxe de 78 arquivos Go: aprovada;
- `gofmt`: aprovado;
- sintaxe dos scripts shell: aprovada;
- pacotes Go independentes das dependências ausentes: aprovados.

## Limites da validação local

O Chromium deste ambiente possui uma política administrativa `URLBlocklist: ["*"]`, que bloqueia HTTP local, `file:` e `data:`. Por isso não foi possível capturar a aplicação renderizada para a comparação visual final.

O teste completo `go test ./...` também não pôde baixar módulos porque o ambiente não resolve `proxy.golang.org`.

A entrega deve ser tratada como candidata para validação visual e funcional na VM. O checklist está em `docs/testing/visual-polish-phase-2-checklist.md`.

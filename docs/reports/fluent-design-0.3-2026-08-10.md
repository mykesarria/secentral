# SECENTRAL — Integração da identidade Fluent 0.3

Data: 2026-08-10

## Objetivo

Integrar o guia `docs/design/secentral-identidade-visual-fluent-design.html` ao
frontend Vue sem alterar rotas, RBAC, IPC, persistência, ownership das telas ou
comportamentos operacionais já aprovados.

## Temas e efeitos

O contrato em `webui/src/app/theme-tokens.css` passa a oferecer:

- `modern-dark` — tema moderno escuro padrão;
- `modern-light` — tema Fluent claro com tokens próprios para texto, estados,
  tabelas, controles e gráficos;
- `classic-dark` — identidade clássica preservada;
- `auto` — efeitos visuais que respeitam as preferências do sistema;
- `reduced` — superfícies sólidas, sem Acrylic, luz responsiva ou movimento.

Tema e efeitos são preferências locais independentes. O bootstrap gerado pelo
frontend aplica `data-theme`, `data-effects` e `color-scheme` antes do módulo
principal, evitando troca perceptível de paleta durante o carregamento.

## Materiais e interação

- Mica permanece estrutural e predominantemente opaca;
- Acrylic fica restrito à topbar, menus, popovers, modais e overlays;
- cards e ações recebem micro-iluminação azul/violeta de baixa opacidade;
- a luz local acompanha o ponteiro por variáveis CSS, sem alterar layout;
- foco por teclado é independente da iluminação;
- `prefers-reduced-motion` e `prefers-reduced-transparency` são respeitados;
- a opção reduzida força o mesmo comportamento mesmo sem preferência do SO.

## Configuração

`Config → Geral → Aparência` agora permite selecionar os três temas e o nível
de efeitos. A mudança é imediata, persistida somente no navegador e não toca o
backend nem qualquer operação privilegiada.

## Correção dos gates de integridade

Os verificadores de Settings, IDS/IPS, Firewall/NAT e runtime ainda procuravam
nomes históricos como `SettingsView-phase5-*`, `index-phase*` e hashes fixos.
Após um build Vite atual, os assets corretos recebiam nomes hashados normais e o
pipeline falhava.

Foi criado `scripts/embedded_assets.py` para resolver o entrypoint diretamente
do `cmd/manager/web/app/index.html` e localizar chunks por prefixos estáveis.
Os gates continuam verificando o conteúdo compilado, mas não dependem mais de
um hash ou rótulo de fase específico.

## Validações executadas

- `npm run build`: aprovado;
- Vue/TypeScript: aprovado;
- paridade com fallback: aprovada;
- runtime local sem CDN: aprovado;
- contrato de temas: 3 temas e 18 pares críticos de contraste aprovados;
- build Vite: 489 módulos transformados;
- carregamento assíncrono: 10 chunks de página;
- entrypoint: 106,2 KB, abaixo do limite de 250 KB;
- grafo de assets incorporados: aprovado;
- `make check-contracts`: aprovado após o build;
- contratos funcionais do frontend: 13/13 aprovados;
- identidade de Conexões no código-fonte e bundle: aprovada.

## Limites desta validação

- Chromium/Chrome não está instalado; a etapa real de cliques e inspeção visual
  foi pulada pelo verificador opcional;
- a toolchain Go não está instalada; `go test`, `go vet`, race detector e build
  dos binários não foram executados neste ambiente;
- a validação final deve repetir `make verify` e a matriz visual dos três temas
  em uma VM Linux com Go 1.25+ e Chromium.

Nenhuma dessas etapas foi marcada como aprovada por inferência.

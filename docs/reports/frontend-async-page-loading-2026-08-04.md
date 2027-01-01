# Carregamento assíncrono e base de polimento — 2026-08-04

## Objetivo

Eliminar a composição que importava e montava todas as telas no carregamento
inicial e criar a primeira base técnica da fase de polimento visual, sem alterar
a arquitetura de informação ou o tamanho dos componentes existentes.

## Implementação

- shell Vue próprio em `webui/src/app/AppShell.vue`;
- registro tipado de páginas em `pageRegistry.ts`;
- imports dinâmicos com `defineAsyncComponent`;
- somente a tela ativa permanece montada;
- navegação por hash com histórico do navegador;
- estados de carregamento e falha próprios;
- repetição automática de carregamento por até duas tentativas;
- navegação removida do runtime JavaScript histórico;
- stream global de métricas transferido para o shell;
- status real de Firewall, IDS/IPS e DNS na sidebar;
- versão, sistema e modo sem fallback otimista;
- `MotionConfig` global com redução de movimento;
- transição curta e uniforme entre páginas;
- tokens iniciais de superfícies, sombras, brilho, bordas, raios e duração;
- verificação automática `npm run check:chunks`.

## Resultado do build

Antes, o bundle principal de JavaScript tinha aproximadamente 586 KB e todas as
telas eram importadas estaticamente.

Depois:

- entrypoint inicial: aproximadamente 104 KB;
- runtime `motion-v`: aproximadamente 122 KB em chunk compartilhado;
- dez chunks de telas independentes;
- CSS de cada tela separado;
- nenhum chunk de tela referenciado diretamente pelo `index.html`;
- nenhum aviso de chunk acima de 500 KB.

Principais chunks JavaScript do build validado:

| Tela | Tamanho aproximado |
|---|---:|
| Dashboard | 47 KB |
| Firewall | 33 KB |
| NAT | 13 KB |
| Conexões | 63 KB |
| DNS | 38 KB |
| IDS/IPS | 19 KB |
| Tetragon | 14 KB |
| Rede | 81 KB |
| Configurações | 43 KB |
| Logs | 4 KB |

## Comportamento

Ao abrir uma tela, o navegador baixa somente seu chunk e dependências ainda não
carregadas. Ao sair, o componente é desmontado; seus `onBeforeUnmount` encerram
polling, observers, EventSource e timers de domínio. O shell permanece ativo e
mantém relógio, saúde e metadados globais.

## Validações executadas

- `npm run typecheck`: PASS;
- `npm run check:parity`: PASS;
- `npm run check:local-runtime`: PASS;
- `npm run build`: PASS;
- `npm run check:chunks`: PASS;
- 10 chunks assíncronos detectados;
- entrypoint abaixo do limite de 250 KB;
- runtime clássico sem função de navegação.

## Próxima etapa visual

Aplicar gradualmente os tokens e o padrão extraído de IPS/IDS e Tetragon,
começando pelo cabeçalho/status real do Firewall, sem redesenhar as telas ou
alterar suas dimensões.

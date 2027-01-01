# Mockup nativo do Tetragon — 2026-07-28

## Escopo

Entrega da primeira feature nativa exclusiva do frontend Vue:

- nova tela Tetragon eBPF;
- entrada imediatamente depois de IDS/IPS e antes de Interfaces;
- conteúdo demonstrativo para Host e Gateway;
- documentação de arquitetura e implantação incremental;
- nenhuma alteração no HTML de fallback;
- nenhuma instalação, API, coleta ou política Tetragon nesta fase.

## Implementação

Arquivos principais:

- `webui/src/features/tetragon/TetragonView.vue`;
- `webui/src/features/tetragon/TetragonNavItem.vue`;
- `webui/src/features/tetragon/tetragon.mock.ts`;
- `webui/src/features/tetragon/types.ts`;
- `webui/src/features/tetragon/tetragon.css`;
- `docs/features/tetragon.md`.

O gerador passou a distinguir:

- 8 telas legadas extraídas;
- 5 telas promovidas para features nativas;
- 1 feature nativa exclusiva.

O manifesto registra Tetragon em `native_only_pages`. A paridade verifica a
raiz da tela, a entrada lateral, a posição da composição, IDs duplicados,
handlers inline, marcação explícita de mockup, ausência de clientes de rede e
ausência completa no fallback.

## Correção da composição lateral

A primeira composição tentou enviar `TetragonNavItem` para `.sidebar` com
`Teleport`. O navegador não encontrava o destino durante a montagem porque a
própria sidebar ainda estava sendo criada na mesma árvore Vue.

A correção gera `AppSidebar.vue` a partir da marcação legada e insere
`TetragonNavItem.vue` diretamente após IDS/IPS. `LegacySidebar.vue` continua
gerado de forma literal para a verificação de paridade, e o fallback permanece
inalterado.

## Resultado da validação

| Verificação | Resultado | Evidência |
|---|---|---|
| `npm run build` | PASS | sincronização, paridade, `vue-tsc`, limpeza e Vite concluídos |
| paridade | PASS | 8 legadas, 5 promovidas e 1 nativa exclusiva |
| composição | PASS | `IdsIpsView → TetragonView → BlocklistsView` |
| posição lateral | PASS | bundle confirma `IDS/IPS → Tetragon → Interfaces` |
| navegação | PASS | clique ativa item, `page-tetragon` e título correspondente |
| regressão de montagem | PASS | `Teleport` ausente e proibido pela paridade |
| fallback | PASS | Tetragon ausente e SHA-256 preservado |
| `/app/` | PASS | HTTP 200 em preview de produção |
| `/app/tetragon` | PASS | HTTP 200 em fallback de rota SPA |
| assets CSS/JS | PASS | HTTP 200 e conteúdo Tetragon presente no bundle |
| interação visual em navegador gráfico | NOT RUN | ambiente de build sem navegador gráfico; validar na VM |
| serviço/API Tetragon real | NOT RUN | fora do escopo; feature permanece mockup |

SHA-256 preservado de `webui/legacy/dashboard.html` e
`cmd/manager/web/dashboard.html`:

```text
03e053e011d5e774fa49bdc1b037bb7f10a018f454d0fedbee34fa7721cf14aa
```

## Limites visíveis na interface

- badges `MOCKUP` e `NÃO INSTALADO`;
- aviso de que eventos não são coletados;
- métricas indisponíveis representadas por `—`;
- botões de diagnóstico/instalação desabilitados;
- eventos marcados como amostras;
- toggles de política somente locais;
- enforcement bloqueado e classificado como futuro.

## Próxima fase sugerida

Implementar apenas o diagnóstico de compatibilidade (`tetra probe config`,
`tetra probe`, BTF e Kernel Lockdown) e expor seu resultado por um contrato
HTTP somente leitura. Instalação e observabilidade real devem formar um patch
posterior separado.

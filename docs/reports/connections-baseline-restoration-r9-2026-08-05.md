# SECENTRAL R9 — restauração funcional controlada da tela Conexões

Data: 5 de agosto de 2026

## Objetivo

Esta revisão inicia a restauração controlada do frontend usando como referência o pacote funcional anterior às alterações gerais de Configurações, carregamento assíncrono e polimento:

- baseline: `secentral-dev-0-1-0-04-08-26-001.tar(2).xz`
- SHA-256 da baseline: `40c6748b021508190e90623415f4304ef8f1589a6c97c9c8008e9129317bd6a5`
- base de integração: SECENTRAL R8

A R9 não reverte Configurações, autenticação, hardening, IPC tipado nem as correções de runtime obtidas na VM. O escopo desta fase é a tela **Conexões** e o carregamento seguro de seus assets incorporados ao Manager.

## Arquivos-fonte restaurados

Foram recuperados da baseline:

- `webui/src/features/connections/ConnectionsView.vue`
- `webui/src/features/connections/useConnections.ts`
- `webui/src/features/connections/useConnectionChart.ts`
- `webui/src/features/connections/connections.css`

Três arquivos são byte a byte iguais à baseline. `ConnectionsView.vue` possui uma única adaptação ao tema atual: o botão **Filtrar** conserva `btn-primary` para manter a hierarquia visual e o contrato do verificador de temas.

## Comportamento restaurado

- A página volta a ser o contêiner da rolagem vertical.
- A tabela deixa de criar uma segunda janela vertical com altura limitada.
- A tabela mantém rolagem horizontal local por possuir largura mínima de 1320 px.
- O corpo volta a ser um `tbody` normal, sem `TransitionGroup` interferindo no layout tabular.
- A paginação completa reaparece quando existem duas ou mais páginas.
- Permanecem os controles de primeira, anterior, páginas numeradas, próxima e última.
- Permanecem os tamanhos de 50, 100, 250 e 500 linhas.
- O polling ao vivo continua a cada três segundos enquanto a página estiver ativa.
- Gráficos e agregações voltam ao comportamento da baseline funcional.

## Precisão DNS preservada

A restauração não remove a melhoria do backend que promove uma conexão conforme surgem evidências melhores:

```text
PTR / low → cache do Unbound / medium → dnstap / high
```

Também permanece a proteção contra rebaixamento de uma resolução `high` para `medium` ou `low`.

## Assets incorporados e cache

O ambiente local não possuía todas as dependências npm necessárias para um build Vite limpo. Para que o pacote continue testável pelo Manager antes do build na VM, o chunk de Conexões incorporado foi corrigido e recebeu nomes novos:

- `ConnectionsView-r9-9762660ceb.js`
- `ConnectionsView-r9-edb018e619.css`

Durante o smoke test foi identificado um problema importante na primeira estratégia de cache: carregar o entrypoint Vite com query string fazia os chunks importarem novamente o mesmo entrypoint sem a query, executando o aplicativo duas vezes.

A estratégia final usa:

- entrypoint novo: `index-r9-4877d139a9.js`;
- `importmap` que direciona a referência histórica `index-Cl5ORU0E.js` para o entrypoint R9;
- nenhum carregamento duplicado do módulo Vue;
- manutenção do entrypoint R8 original no pacote para consistência dos assets históricos.

## Smoke test em navegador

A política do Chromium deste ambiente bloqueia navegação direta para hosts locais. O teste foi executado pelo Chrome DevTools Protocol, interceptando e respondendo localmente aos assets e APIs, sem Internet.

Carga simulada: 123 conexões, alternando confiança `high`, `medium` e `low`.

Resultado inicial em 1440 × 900:

```text
Linhas da página:                 50
Confiança high visível:           17
Confiança medium visível:         17
Confiança low visível:            16
Paginação:                        Página 1 de 3
Resumo:                           mostrando 1–50 de 123 conexões
Rolagem vertical da página:       ativa
Altura máxima da tabela:          none
Rolagem horizontal da tabela:     ativa
Erros de runtime/console:         nenhum
```

Interação da paginação:

```text
Página 2: 50 linhas, intervalo 51–100, primeiro domínio host-51.example.test
Página 3: 23 linhas, intervalo 101–123, último domínio host-123.example.test
```

Responsividade:

| Resolução | Overflow horizontal global | Rolagem vertical da página | Rolagem horizontal da tabela | Colunas analíticas |
|---|---:|---:|---:|---:|
| 1440 × 900 | não | sim | sim | 4 |
| 1024 × 700 | não | sim | sim | 2 |
| 640 × 760 | não | sim | sim | 1 |

## Verificações aprovadas

- integridade específica de Conexões;
- promoção DNS sem downgrade;
- 93 rotas backend, sendo 88 APIs;
- 77 chamadas frontend com método e rota correspondentes;
- 22 rotas de Configurações com RBAC esperado;
- 33 ações IPC do Manager presentes no dispatcher do Net-Daemon;
- limites de privilégio e invariantes da Configuração;
- hardening do instalador e do Manager;
- sintaxe dos scripts shell;
- paridade do frontend legado/promovido;
- runtime sem CDN;
- sistema de temas;
- dez chunks assíncronos;
- sintaxe de todos os JavaScript incorporados;
- sintaxe dos verificadores Python;
- smoke visual e funcional no Chromium via CDP.

## Limitações da validação local

### Frontend limpo

`npm ci --offline` não pôde concluir porque `vue-tsc-3.3.8` não está no cache do registry deste ambiente. A fonte deve ser recompilada na VM para produzir o bundle definitivo a partir dos arquivos restaurados.

### Go

O ambiente possui Go 1.23.2, enquanto o projeto exige Go 1.25 ou superior. O download automático do toolchain foi bloqueado por ausência de acesso DNS. Não houve mudança Go nesta revisão; os contratos atuais e os testes de regressão foram preservados.

## Validação recomendada na VM

```bash
export GOTOOLCHAIN=local
export PATH="/usr/local/go/bin:$PATH"

./scripts/verify.sh 2>&1 | tee verify-r9-connections.log
```

O build limpo do frontend na VM deve substituir os assets incorporados provisórios pelos assets gerados diretamente da fonte restaurada.

## Atualização mínima

A R9 não altera o Net-Daemon em relação à R8. Depois do build do frontend, somente o Manager precisa ser recompilado e substituído.

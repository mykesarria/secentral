# Verificador funcional do frontend

O verificador funcional valida comportamento operacional da interface sem comparar
cores, sombras, espaçamento, fontes ou screenshots. Ele foi adicionado na R12.4
como uma revisão exclusivamente de testes.

## Limite da revisão

A R12.4 não altera rotas HTTP, ações IPC, SQL, componentes de produção, CSS,
layout, binários, instalador ou assets implantados. O arquivo
`docs/reference/contracts/r12.3-production-files.sha256` fixa os hashes dos
arquivos de produção da R12.3 e `scripts/check-r12.4-test-only.py` confirma esse
limite.

## Duas camadas

### Contratos funcionais estáticos

`tools/behavior/check-functional-contracts.mjs` verifica diretamente as fontes e
os assets implantados. Entre outros pontos, confirma:

- dez telas carregadas por importação dinâmica;
- somente a página ativa montada pelo Vue;
- listeners, polling, observers, animações e gráficos encerrados no lifecycle;
- rota canônica de serviços;
- estados de loading, erro e sucesso;
- paginação, filtro, hostname, processo e CSV de Conexões;
- resposta `stale/warning` da consulta APT;
- bloqueio de ações concorrentes;
- correspondência entre comportamento presente nas fontes e no bundle implantado.

### Comportamento real em Chromium

`tools/behavior/run-browser-tests.mjs` abre os assets compilados que seriam
incorporados ao Manager e controla o navegador pelo Chrome DevTools Protocol.
As APIs são simuladas localmente, sem Internet e sem servidor SECENTRAL.

Os cenários atuais montam componentes, clicam botões, digitam valores, simulam
respostas HTTP e verificam:

1. carregamento dinâmico do Dashboard e aviso APT desatualizado;
2. desmontagem de Conexões e encerramento do polling;
3. paginação, filtro e exportação CSV com hostname e processo;
4. início do Unbound pela rota canônica e bloqueio de clique duplicado;
5. preservação do detalhe de erro do Unbound e restauração do botão;
6. salvamento do hostname pela rota e payload corretos;
7. prevenção de duas requisições quando o botão de salvar é acionado duas vezes.

## Dependências

A suíte não adiciona pacotes npm. Ela utiliza somente Node.js e, para a etapa
real de navegador, Chromium ou Google Chrome instalado no sistema.

O executável pode ser informado explicitamente:

```bash
export CHROMIUM_BIN=/usr/bin/chromium
```

## Comandos

Executar toda a suíte, exigindo navegador:

```bash
make test-frontend-behavior
```

Executar os contratos e pular somente a etapa do navegador quando Chromium não
estiver disponível:

```bash
make test-frontend-behavior-optional
```

Comandos diretos:

```bash
cd webui
npm run check:functional-contracts
npm run test:behavior:browser:required
npm run test:behavior
```

Integrar à validação completa da VM:

```bash
./scripts/verify.sh --frontend-behavior
```

## Interpretação

Uma falha não significa necessariamente que a tela inteira esteja indisponível.
Ela identifica um contrato funcional específico que não foi cumprido. O relatório
deve ser lido até o nome do cenário e a diferença observada.

Exemplos:

- `2 !== 1` em clique duplo significa duas requisições para uma ação que deveria
  produzir somente uma;
- ausência de `checked_at` no bundle significa que a fonte possui o campo, mas o
  asset implantado foi gerado de outra revisão ou perdeu a normalização;
- polling que continua crescendo depois da navegação indica tela anterior ainda
  ativa ou cleanup incompleto.

## O que não é testado

Esta suíte não mede aparência visual, alinhamento por pixel, contraste, qualidade
de gráficos ou compatibilidade entre navegadores. Esses pontos permanecem em
checklists visuais separados.

## Atualização R12.5

A R12.4 revelou duas regressões reais e uma fragilidade do próprio verificador.
A R12.5 corrige esses pontos. Os alvos `test-frontend-behavior*` passam a fazer
um build frontend limpo antes dos testes; a Config bloqueia duas gravações no
mesmo ciclo; os campos APT `stale/warning` estão presentes também nos assets
entregues; e o teste de identidade não depende mais de nomes minificados.

A etapa real usa um servidor HTTP local efêmero. Quando Chromium não existe ou
está instalado sob uma política que bloqueia a navegação local, o alvo
`test-frontend-behavior-optional` registra `SKIP`. O alvo sem `-optional`
continua exigindo um navegador realmente utilizável.

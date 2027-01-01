# Relatório — verificador funcional do frontend SECENTRAL R12.4

Data: 2026-08-06

## Objetivo

Criar a camada de testes funcionais discutida para a interface: botões, entradas,
saídas, métodos HTTP, payloads, loading, sucesso, erro, paginação, filtros,
exportação e lifecycle. A revisão não modifica o comportamento de produção.

## Limite comprovado

Foram preservados byte a byte 346 arquivos da R12.3 que pertencem ao runtime:
backend, Net-Daemon, frontend ativo, assets incorporados, configurações, instalador,
fontes Vue, Go modules e lockfile npm.

A comprovação fica em:

- `docs/reference/contracts/r12.3-production-files.sha256`;
- `scripts/check-r12.4-test-only.py`.

As mudanças da R12.4 estão limitadas a ferramentas de teste, comandos do
Makefile/package.json, documentação e este relatório.

## Implementação

A suíte não adicionou Vitest, jsdom, Playwright ou outras dependências. O ambiente
de build não disponibilizava esses pacotes no registro configurado. Foi criada
uma solução local baseada em Node.js e Chrome DevTools Protocol que testa os
assets compilados reais.

Arquivos principais:

- `webui/tools/behavior/check-functional-contracts.mjs`;
- `webui/tools/behavior/run-browser-tests.mjs`;
- `webui/tools/behavior/run-suite.mjs`.

O navegador recebe uma cópia temporária dos assets e um backend simulado. A cópia
temporária adapta somente caminhos `file://`; nenhum asset no repositório é
reescrito.

## Resultado sobre a R12.3

### Contratos estáticos

```text
11/13 checks passed
```

### Comportamento em Chromium

```text
5/7 scenarios passed
```

### Comportamentos aprovados

- chunks dinâmicos principais carregam;
- Conexões encerra polling quando é desmontada;
- paginação e filtro por hostname funcionam;
- CSV contém hostname e processo;
- Iniciar Unbound usa a rota canônica;
- clique duplicado em Iniciar Unbound é bloqueado;
- detalhe do erro do Unbound chega à tela;
- botão do Unbound é restaurado após erro;
- Config envia `PUT /api/settings/general` com hostname e modo corretos.

## Defeitos encontrados pelo novo verificador

### 1. Fonte e bundle do Dashboard estão divergentes

As fontes normalizam:

```text
checked_at
refreshed
stale
warning
```

O bundle implantado da R12.3 normaliza apenas total, segurança, kernel e pacotes.
Quando a API responde `stale=true` com `warning`, os números são atualizados, mas
o aviso não aparece.

O teste real comprovou:

- `POST /api/system/updates/check` foi executado uma vez;
- a resposta simulada continha `stale=true` e a mensagem;
- o elemento `.dashboard-updates-error` não foi renderizado.

Isso indica asset compilado desatualizado ou produzido antes da implementação
presente em `webui/src`.

### 2. Config permite duas gravações no mesmo clique lógico

O botão fica visualmente desabilitado quando `saving=true`, mas
`saveGeneralConfig()` não possui guarda inicial `if (saving.value) return`.
Dois eventos disparados no mesmo ciclo executam duas vezes:

```text
PUT /api/settings/general
```

O teste observou duas requisições, embora o contrato esperado seja uma.

## Classificação

A suíte foi implementada e executada corretamente. O resultado vermelho é uma
saída válida do verificador: ele encontrou dois comportamentos que os verificadores
anteriores não alcançavam.

A R12.4 não corrige esses dois pontos porque seu escopo é exclusivamente de testes.
Uma revisão posterior deve corrigir o código/asset e então alcançar:

```text
13/13 contratos funcionais
7/7 cenários Chromium
```

## Comandos

```bash
make test-frontend-behavior
make test-frontend-behavior-optional
./scripts/verify.sh --frontend-behavior
```

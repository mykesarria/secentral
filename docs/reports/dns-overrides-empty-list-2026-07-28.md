# Lista vazia de overrides DNS — 2026-07-28

## Sintoma

Em uma instalação sem whitelist ou blacklist manual, o navegador registrava:

```text
TypeError: can't access property "filter", overrides is null
```

O erro ocorria em `loadDNSOverrides()` tanto no fallback `/dashboard` quanto no
runtime legado da tela DNS em `/app`.

## Causa

Uma slice Go não inicializada era serializada como `null`. O frontend assumia
que toda resposta `200` de `GET /api/dns/overrides` era um array e chamava
`.filter()` diretamente.

## Correção

- o armazenamento inicializa a coleção vazia;
- o handler garante o contrato JSON `[]`, inclusive se outro armazenamento
  devolver uma slice `nil`;
- o frontend usa somente payloads que sejam arrays e trata os demais como
  coleção vazia;
- um teste de regressão exige resposta HTTP `200` com corpo `[]`.

## Validação

| Verificação | Estado |
|---|---|
| sincronização e paridade do frontend | PASS |
| TypeScript/Vue | PASS |
| build Vite de produção | PASS |
| teste Go de regressão | NOT RUN — toolchain Go indisponível no workspace |

Na VM, uma instalação sem overrides deve mostrar “Nenhum domínio adicionado.”
nas duas listas e não registrar exceção no console.

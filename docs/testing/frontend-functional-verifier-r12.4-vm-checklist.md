# Checklist de VM — verificador funcional do frontend R12.4

## Preparação

```bash
cd ~/secentral-0.1.0-dev-source
node --version
npm --version
command -v chromium || command -v google-chrome
python3 scripts/check-r12.4-test-only.py
```

O último comando deve informar que 346 arquivos de produção da R12.3 permanecem
inalterados.

## Contratos sem navegador

```bash
cd webui
npm run check:functional-contracts
```

Após corrigir todos os defeitos detectados, o resultado esperado é:

```text
Frontend functional contracts: 13/13 checks passed
```

## Cenários no navegador

```bash
export CHROMIUM_BIN="$(command -v chromium || command -v google-chrome)"
npm run test:behavior:browser:required
```

Resultado esperado após as correções:

```text
Frontend browser behavior: 7/7 scenarios passed
```

## Suíte completa

```bash
npm run test:behavior
```

Ou a partir da raiz:

```bash
make test-frontend-behavior
```

## Validação junto ao projeto

```bash
cd ..
./scripts/verify.sh --frontend-behavior
```

Esse comando também executa build Vue, contratos backend, testes Go, `go vet`,
binários, instalador e verificações já existentes.

## Teste instalado

Depois de gerar e instalar um build novo, repetir no navegador real:

1. Dashboard → **Verificar agora** com resposta APT `stale=true`;
2. Conexões → aguardar dois ciclos e navegar para DNS;
3. voltar para Conexões e confirmar que existe apenas um polling;
4. filtrar por hostname conhecido e exportar CSV;
5. clicar duas vezes rapidamente em **Iniciar Unbound**;
6. simular erro do backend e confirmar que o botão volta a ficar utilizável;
7. clicar duas vezes rapidamente em **Salvar alterações** da Config.

A aba Network do navegador deve mostrar somente uma requisição POST/PUT para cada
ação de usuário.

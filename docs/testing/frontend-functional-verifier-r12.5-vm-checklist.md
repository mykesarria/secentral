# Checklist de VM — SECENTRAL R12.5

Execute a partir da raiz `secentral-0.1.0-dev-source`.

## 1. Ambiente

```bash
go version
node --version
npm --version
```

Go deve ser 1.25 ou superior.

## 2. Escopo e contratos

```bash
make check-fix-scope
make check-contracts
```

## 3. Build frontend e suíte sem exigir Chromium

```bash
make test-frontend-behavior-optional
```

Resultado esperado sem Chromium: 13/13 contratos, identidade aprovada e etapa browser marcada como `SKIP`.

## 4. Suíte real em navegador

Quando Chromium/Chrome estiver disponível e sem política que bloqueie localhost:

```bash
export CHROMIUM_BIN=/usr/bin/chromium   # ajuste se necessário
make test-frontend-behavior
```

Resultado esperado: todos os sete cenários de navegador aprovados.

## 5. Backend

```bash
go mod verify
go test ./...
go test -race ./...
go vet ./...
```

## 6. Build final

```bash
rm -rf dist
make build
ls -lh dist/secentral-manager dist/secentral-netdaemon
```

A falha antiga `non-name entry.Domain on left side of :=` não pode reaparecer.

## 7. Validação completa

Sem exigir navegador:

```bash
./scripts/verify.sh
```

Com navegador obrigatório:

```bash
./scripts/verify.sh --frontend-behavior
```

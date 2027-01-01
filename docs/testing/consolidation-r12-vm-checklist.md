# Checklist de validação da R12 na VM

## 1. Toolchain

```bash
cd ~/secentral-0.1.0-dev-source
export GOTOOLCHAIN=auto
GO_BIN="$(go env GOROOT)/bin/go"
"$GO_BIN" version
```

A versão deve ser Go 1.25 ou superior. Depois:

```bash
export GOTOOLCHAIN=local
export GOFLAGS="-mod=readonly -buildvcs=false"
export CGO_ENABLED=0
```

## 2. Contratos e documentação

```bash
make check-contracts GO="$GO_BIN"
make docs-check GO="$GO_BIN"
make format-check GO="$GO_BIN"
```

## 3. Testes Go

```bash
"$GO_BIN" mod download
"$GO_BIN" mod verify
"$GO_BIN" test ./...
"$GO_BIN" test -race ./...
"$GO_BIN" vet ./...
```

O pacote `internal/blocklist` deve passar como usuário comum, inclusive:

```bash
"$GO_BIN" test ./internal/blocklist -run 'TestWriteUnboundRPZ' -count=1
```

## 4. Frontend

```bash
cd webui
npm ci
npm run typecheck
npm run build
cd ..
```

Confirme que nenhum arquivo em `docs/archive` entra nos chunks.

## 5. Build

```bash
make build GO="$GO_BIN"
ls -lh dist/secentral-manager dist/secentral-netdaemon
"$GO_BIN" version -m dist/secentral-manager | head -20
"$GO_BIN" version -m dist/secentral-netdaemon | head -20
```

## 6. Instalador e porta ocupada

Antes de instalar, mantenha temporariamente um processo diferente na porta 8080
e confirme que o instalador interrompe antes de instalar pacotes. Depois libere
a porta e execute:

```bash
sudo bash installer/install.sh -v
```

Uma atualização com o próprio `secentral-manager` na porta deve continuar
permitida.

## 7. Regressão funcional

Validar:

- login, troca obrigatória de senha e logout;
- Dashboard e SSE;
- Firewall e reaplicação nftables;
- NAT;
- Conexões, paginação, filtros e domínios `medium/high`;
- DNS, tomada do resolvedor e dnstap;
- Suricata por IDS/IPS e Config;
- DHCP por Rede e Config;
- consulta de atualizações APT;
- backup e restauração;
- reinício do Manager e Net-Daemon;
- reboot da VM.

## 8. Pacotes

```bash
make package-source
make package-evidence
cd dist
sha256sum -c *.sha256
```

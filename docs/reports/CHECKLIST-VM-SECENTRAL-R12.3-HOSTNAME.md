# Checklist VM — SECENTRAL R12.3 hostname

## 1. Extrair em diretório novo

```bash
cd ~
tar -xJf secentral-dev-0-1-0-hostname-precision-r12.3.tar.xz
cd secentral-0.1.0-dev-source
```

## 2. Validar checksums e ferramentas

```bash
sha256sum -c ../secentral-dev-0-1-0-hostname-precision-r12.3.tar.xz.sha256
export GOTOOLCHAIN=auto
GO_BIN="$(go env GOROOT)/bin/go"
"$GO_BIN" version
node --version
npm --version
```

## 3. Contratos e comportamento incorporado

```bash
python3 scripts/check-backend-contracts.py
python3 scripts/check-settings-integrity.py
python3 scripts/check-preserved-contracts.py
python3 scripts/check-source-layout.py
python3 scripts/check-connections-integrity.py
python3 scripts/generate-architecture-inventory.py --check
node webui/tools/build/check-asset-graph.mjs
node webui/tools/behavior/check-connections-identity.mjs
```

## 4. Build Vue limpo

```bash
cd webui
rm -rf node_modules
npm ci
npm run typecheck
npm run build
npm run check:asset-graph
npm run check:connections-identity
cd ..
```

Depois do build, repetir:

```bash
python3 scripts/check-connections-integrity.py
```

## 5. Go completo

```bash
export GOTOOLCHAIN=local
export CGO_ENABLED=0
export GOFLAGS="-mod=readonly -buildvcs=false"

"$GO_BIN" mod verify
"$GO_BIN" test ./...
"$GO_BIN" test -race ./...
"$GO_BIN" vet ./...
```

## 6. Build dos binários

```bash
rm -rf dist
make build GO="$GO_BIN"
ls -lh dist/secentral-manager dist/secentral-netdaemon
```

## 7. Instalar

```bash
sudo installer/install.sh -v
```

Depois do primeiro acesso, altere a senha administrativa gerada pelo instalador.

## 8. Testar identidade local

```bash
hostnamectl --static
curl -k -b '<cookie>' https://127.0.0.1:8080/api/connections
```

Confirmar que os fluxos possuem `local_host` igual ao hostname do sistema.

## 9. Testar acesso web na porta 8080

De outra máquina, abrir a interface e confirmar:

- o IP remoto aparece;
- `_gateway` não aparece;
- sem nome legítimo, aparece `Nome não identificado`;
- detalhes mostram `secentral-manager`, usuário e PID quando disponíveis.

## 10. Testar SSH

De uma máquina com hostname conhecido:

```bash
ssh usuario@IP_DO_SECENTRAL
```

Confirmar:

- direção de entrada;
- serviço SSH;
- processo `sshd`;
- hostname remoto quando conhecido por DHCP, reserva, inventário ou PTR válido;
- IP como fallback quando o hostname não for conhecido.

Repetir usando diretamente o IP remoto e verificar que o sistema não inventa nome.

## 11. Testar ping

De uma máquina conhecida:

```bash
ping -c 4 IP_DO_SECENTRAL
```

Confirmar que o fluxo ICMP usa a identidade já conhecida do IP/MAC. Sem fonte de identidade, deve mostrar o IP.

## 12. Testar prioridades

1. definir um nome manual para um dispositivo;
2. gerar nova conexão;
3. confirmar origem `manual` e confiança alta;
4. confirmar que um PTR posterior não substitui o nome manual;
5. remover nome manual e validar fallback para reserva/DHCP/PTR.

## 13. Testar domínio separado

Acessar um domínio externo com Unbound/dnstap ativos e confirmar:

- `remote_host` representa o endpoint quando houver hostname;
- `domain` representa o nome solicitado;
- `dns_source=dnstap` ou `unbound-cache`;
- o domínio não é preenchido por PTR de conexão de entrada.

## 14. Exportar CSV

Confirmar as colunas:

```text
RemoteHost
RemoteHostSource
RemoteHostConfidence
LocalHost
DNSObservedAt
ProcessPID
ProcessUID
ProcessName
ProcessUser
```

Pesquisar por aliases inválidos:

```bash
grep -E '(^|,)(_gateway|_localdnsstub)(,|$)' secentral-connections-*.csv
```

O comando não deve encontrar hostname ou domínio sintético.

## 15. Reboot

```bash
sudo reboot
```

Após o retorno:

```bash
sudo systemctl status secentral-manager secentral-netdaemon unbound suricata --no-pager
```

Repetir acesso web, SSH, ping, domínio externo e exportação CSV.

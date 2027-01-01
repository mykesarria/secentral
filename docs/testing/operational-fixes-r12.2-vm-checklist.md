# Checklist de VM — SECENTRAL R12.2

## 1. Build limpo

```bash
cd ~/secentral-0.1.0-dev-source
export GOTOOLCHAIN=auto
GO_BIN="$(go env GOROOT)/bin/go"
"$GO_BIN" version
export GOTOOLCHAIN=local
"$GO_BIN" mod verify
"$GO_BIN" test ./...
"$GO_BIN" test -race ./...
"$GO_BIN" vet ./...
node webui/tools/build/check-asset-graph.mjs
./scripts/verify.sh
rm -rf dist
make build GO="$GO_BIN"
```

## 2. Dashboard

1. Instalar/reiniciar Manager e Net-Daemon.
2. Abrir DevTools com cache desativado.
3. Acessar `#/dashboard` e recarregar.
4. Confirmar HTTP 200 e MIME JavaScript para todos os módulos.
5. Confirmar ausência de `error loading dynamically imported module`.
6. Executar:

```bash
curl -k -I https://127.0.0.1:8080/app/assets/arquivo-inexistente.js
```

Resultado esperado: HTTP 404, nunca `text/html` com HTTP 200.

## 3. Unbound no Linux Mint/NetworkManager

1. Confirmar estado inicial parado.
2. Iniciar pela tela DNS.
3. Executar:

```bash
sudo systemctl status unbound --no-pager
resolvectl dns
resolvectl domain
sudo unbound-control stats_noreset | grep total.num.queries
getent ahostsv4 example.com
sudo unbound-control stats_noreset | grep total.num.queries
```

Esperado para a interface Host/WAN:

```text
DNS: 127.0.0.1
Domains: ~.
```

O segundo contador deve ser maior que o primeiro.

4. Confirmar eventos dnstap e promoção `medium/high`.
5. Parar pela tela DNS.
6. Confirmar que o DNS recebido pelo sistema operacional voltou:

```bash
resolvectl dns
resolvectl domain
sudo systemctl is-active unbound
```

7. Repetir após reboot e após restart do Manager.

## 4. Conexões SSH e Web

1. Abrir uma sessão SSH para a VM.
2. Abrir a Web UI na porta 8080.
3. Na tela Conexões, confirmar:
   - SSH como **Entrada**;
   - serviço **SSH** e porta 22;
   - Web UI como **Entrada** e porta 8080;
   - hostname real da VM abaixo do endpoint local;
   - ausência de `_gateway` como domínio remoto;
   - IP remoto preservado quando não houver hostname confiável.
4. Criar uma conexão HTTPS de saída e confirmar que continua como **Saída / HTTPS**.
5. Navegar para outra tela e retornar; confirmar um único polling.

## 5. Regressões

- filtros, ordenação e paginação 50/100/250/500;
- primeira/anterior/numeradas/próxima/última;
- DNS `low -> medium -> high` sem downgrade;
- iniciar/parar/reiniciar Suricata e DHCP pelos controladores canônicos;
- consulta de updates;
- reboot completo e journal sem loop de restart.

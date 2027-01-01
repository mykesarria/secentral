# Checklist de VM — SECENTRAL R11

## 1. Preparar a VM

A VM usada anteriormente tinha o serviço legado `linuxfw` ocupando a porta
8080. Antes da instalação, confirme que não existe outro processo escutando:

```bash
sudo ss -lntp | grep ':8080' || true
sudo systemctl disable --now linuxfw 2>/dev/null || true
sudo systemctl reset-failed linuxfw 2>/dev/null || true
```

Não remova dados antigos antes de confirmar se precisam ser preservados.

## 2. Extrair e validar o pacote

```bash
sha256sum -c secentral-dev-0-1-0-servicos-unificados-updates-r11.tar.xz.sha256

rm -rf /tmp/secentral-r11
mkdir -p /tmp/secentral-r11

tar -xJf secentral-dev-0-1-0-servicos-unificados-updates-r11.tar.xz \
  -C /tmp/secentral-r11

cd /tmp/secentral-r11/secentral-0.1.0-dev-source
```

## 3. Selecionar o Go real

```bash
export GOTOOLCHAIN=auto
GO_BIN="$(go env GOROOT)/bin/go"
"$GO_BIN" version
```

A versão deve ser Go 1.25 ou superior.

```bash
export GOTOOLCHAIN=local
export CGO_ENABLED=0
export GOFLAGS='-mod=readonly -buildvcs=false'

"$GO_BIN" mod download
"$GO_BIN" mod verify
```

## 4. Executar a suíte completa

Os testes de RPZ realizam `chown` e precisam de root. Use o caminho exato do
Go selecionado, para o `sudo` não voltar ao Go 1.24 do sistema:

```bash
sudo install -d -o root -g root -m 0755 \
  /var/cache/secentral/go-build \
  /var/cache/secentral/go-mod

sudo env \
  HOME=/root \
  PATH="$(dirname "$GO_BIN"):/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
  GOTOOLCHAIN=local \
  CGO_ENABLED=0 \
  GOFLAGS='-mod=readonly -buildvcs=false' \
  GOCACHE=/var/cache/secentral/go-build \
  GOMODCACHE=/var/cache/secentral/go-mod \
  "$GO_BIN" test ./... -count=1
```

Depois:

```bash
./scripts/verify.sh 2>&1 | tee verify-r11.log
```

## 5. Compilar os dois binários

Como usuário normal:

```bash
rm -rf dist
make build GO="$GO_BIN"

ls -lh dist/secentral-manager dist/secentral-netdaemon
"$GO_BIN" version -m dist/secentral-manager | head -20
"$GO_BIN" version -m dist/secentral-netdaemon | head -20
```

## 6. Instalar

O instalador deve reutilizar os binários de `dist/`:

```bash
sudo bash installer/install.sh -v 2>&1 | tee install-r11.log
```

Não use `--rebuild` nesta etapa.

Confirme:

```bash
sudo systemctl daemon-reload
sudo systemctl status secentral-netdaemon secentral-manager --no-pager --full
sudo ss -lntp | grep ':8080'
```

## 7. Validar a rota canônica

No navegador, abra a aba Rede/Network do console. Ao iniciar ou parar os
serviços por suas telas próprias e pela Config, as solicitações devem usar:

```text
POST /api/system/services/unbound/start|stop|restart
POST /api/system/services/suricata/start|stop|restart
POST /api/system/services/dhcp/start|stop|restart
```

Não devem aparecer:

```text
/api/dns/start
/api/dns/stop
/api/ids/start
/api/ids/stop
/api/settings/services/.../toggle
/api/settings/services/.../restart
```

## 8. Testar Unbound

```bash
sudo journalctl -u secentral-manager -u secentral-netdaemon -u unbound \
  --since '-10 minutes' --no-pager

sudo test -S /run/secentral-dnstap/dnstap.sock
sudo unbound-control status
resolvectl status 2>/dev/null || cat /etc/resolv.conf
```

Após iniciar pela tela DNS, pare pela Config e repita no sentido inverso. O
resultado operacional deve ser idêntico.

Gere consultas e confira a correlação:

```bash
getent ahosts github.com
getent ahosts cloudflare.com
sleep 3
sudo unbound-control dump_cache | head -50
```

## 9. Testar Suricata

Inicie pela tela IDS/IPS e reinicie pela Config. Depois faça o inverso.

```bash
sudo systemctl status suricata --no-pager --full
sudo journalctl -u suricata -u secentral-netdaemon \
  --since '-10 minutes' --no-pager
sudo nft list table inet secentral
```

Confirme que não ocorreu um simples start de unit sem validação/configuração e
que as regras/NFQUEUE permaneceram consistentes.

## 10. Testar DHCP

Teste somente com uma configuração válida e no modo adequado. Confirme que a
Config não consegue iniciar DHCP sem escopo/interface válidos.

```bash
sudo systemctl status secentral-dhcp --no-pager --full
sudo journalctl -u secentral-dhcp -u secentral-netdaemon \
  --since '-10 minutes' --no-pager
```

## 11. Testar atualizações

No navegador, execute "Verificar atualizações". Também teste diretamente com
uma sessão autenticada ou pelo console do navegador:

```javascript
fetch('/api/system/updates/check', {
  method: 'POST',
  credentials: 'include'
}).then(async response => ({
  status: response.status,
  body: await response.json()
})).then(console.log)
```

O esperado é HTTP 200 com `refreshed=true`, ou HTTP 200 com `stale=true` e um
`warning` quando somente a atualização dos índices falhar.

Se ainda houver 503, a resposta agora deve trazer o detalhe. Colete:

```bash
sudo journalctl -u secentral-netdaemon -u secentral-manager \
  --since '-10 minutes' --no-pager -o cat

sudo -u root env \
  DEBIAN_FRONTEND=noninteractive \
  LC_ALL=C LANG=C \
  /usr/bin/apt-get \
    -o DPkg::Lock::Timeout=30 \
    -o Acquire::Retries=2 \
    -o Acquire::http::Timeout=20 \
    -o Acquire::https::Timeout=20 \
    -o APT::Update::Error-Mode=any \
    update -qq

/usr/bin/apt list --upgradable
```

## 12. Reboot e regressão

```bash
sudo reboot
```

Depois do retorno:

```bash
sudo systemctl status \
  secentral-netdaemon \
  secentral-manager \
  unbound \
  suricata \
  secentral-dhcp \
  --no-pager --full

curl -k -I https://127.0.0.1:8080/app/
```

Revise Conexões, DNS, IDS/IPS, Rede, Config, Firewall e Dashboard.

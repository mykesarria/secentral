# Checklist VM — Conexões R9

## Build

```bash
export GOTOOLCHAIN=local
export PATH="/usr/local/go/bin:$PATH"
./scripts/verify.sh 2>&1 | tee verify-r9-connections.log
```

Confirme que passam:

```bash
python3 scripts/check-connections-integrity.py
```

## Instalação somente do Manager

```bash
CGO_ENABLED=0 \
GOFLAGS="-mod=readonly -buildvcs=false" \
/usr/local/go/bin/go build \
  -trimpath \
  -ldflags="-s -w" \
  -o /tmp/secentral-manager-r9 \
  ./cmd/manager

sudo systemctl stop secentral-manager
sudo cp -a /usr/local/bin/secentral-manager /usr/local/bin/secentral-manager.pre-r9
sudo install -o root -g secentral -m 0750 \
  /tmp/secentral-manager-r9 \
  /usr/local/bin/secentral-manager
sudo systemctl start secentral-manager
```

## Teste visual e funcional

1. Faça recarregamento completo do navegador.
2. Abra **Conexões**.
3. Confirme que a página inteira rola verticalmente.
4. Confirme que a tabela rola horizontalmente sem cortar as outras seções.
5. Com mais de 50 conexões, confirme a paginação abaixo da tabela.
6. Teste primeira, anterior, página 2, próxima e última.
7. Teste 50, 100, 250 e 500 linhas.
8. Confirme badges DNS `high`, `medium` e `low` quando houver dados correspondentes.
9. Aguarde pelo menos 30 segundos para observar promoções de PTR para cache do Unbound.
10. Gere uma consulta DNS observada por dnstap e confira a promoção para `high`.
11. Navegue para outra tela e retorne; o polling deve reiniciar sem duplicar requisições.
12. Teste em 1440 px, aproximadamente 1024 px e uma janela estreita.

## Logs

```bash
sudo journalctl \
  -u secentral-manager \
  -u secentral-netdaemon \
  --since "-10 minutes" \
  --no-pager
```

Não devem surgir novos `i/o timeout`, `broken pipe` ou falhas de decodificação IPC.

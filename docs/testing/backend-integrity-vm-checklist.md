# Checklist de backend e Config na VM

## 1. Build limpo

```bash
export PATH="$HOME/.local/toolchains/go1.26.5/bin:$PATH"
export GOTOOLCHAIN=local
./scripts/verify.sh 2>&1 | tee verify-backend-integrity.log
```

Obrigatório: `npm ci`, Vue/TypeScript, Vite, `go mod verify`, `go test -race
./...`, `go vet ./...` e os dois binários devem terminar em PASS.

## 2. Instalação e diagnóstico

```bash
sudo bash installer/install.sh --rebuild \
  --go-archive /caminho/go1.26.5.linux-amd64.tar.gz
sudo /usr/local/sbin/secentral-doctor | tee secentral-doctor.log
```

## 3. Config — Geral

- Salvar idioma, domínio, retenção e `America/Porto_Velho`.
- Alterar hostname e conferir `hostnamectl` após reinício.
- Alternar Host → Gateway somente com WAN e LAN distintas.
- Alternar Gateway → Host e confirmar:

```bash
sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding
systemctl is-active secentral-dhcp
systemctl is-enabled secentral-dhcp
```

No modo Host, ambos os sysctls devem ser `0` e DHCP não pode permanecer ativo.
- Criar duas interfaces com papel WAN e confirmar que o backend rejeita a
  ambiguidade, sem alterar o sistema.
- Enviar duas alterações gerais simultâneas e confirmar HTTP 409 para uma delas.

## 4. Config — Serviços

- Consultar status, PID, memória e uptime.
- Reiniciar Unbound e Suricata quando ativos.
- Confirmar que serviços opcionais inativos não são iniciados por `restart-all`.
- Confirmar que Manager e Net-Daemon reiniciam por ação adiada e que a resposta
  chega antes da queda temporária.
- Tentar IDs de serviços inexistentes e confirmar rejeição.

## 5. Config — Segurança

- Criar admin, operador e somente leitura.
- Confirmar que readonly não executa mutações.
- Confirmar que operador executa diagnósticos, mas não administração.
- Suspender e bloquear conta; tokens existentes devem parar de funcionar.
- Alterar perfil e senha; access e refresh anteriores devem ser rejeitados.
- Tentar suspender/excluir/rebaixar o último administrador ativo.
- Criar usuário com senha temporária e confirmar que só senha/logout ficam
  disponíveis até a troca.
- Repetir logins inválidos e validar bloqueio progressivo e auditoria.
- Testar logout com access token expirado e refresh cookie válido.
- Manter atividade real por mais de 15 minutos e confirmar que não há logout.
- Deixar somente polling por 15 minutos e confirmar expiração por inatividade.
- Abrir duas abas e confirmar que a rotação simultânea não revoga a sessão.

## 6. Config — Manutenção

- Limpar cache DNS e verificar log do Net-Daemon.
- Reaplicar nftables a partir da política persistida.
- Executar `VACUUM`, `ANALYZE` e checkpoint.
- Expurgar logs conforme a retenção configurada.
- Limpar conntrack com aviso e observar novas sessões.
- Disparar duas manutenções simultâneas; uma deve receber HTTP 409.

## 7. Backup e restauração

- Exportar com frase forte.
- Rejeitar frase curta, frase errada e arquivo modificado.
- Restaurar backup válido e confirmar logout de todas as sessões.
- Confirmar permissões 0600 do arquivo de etapa.
- Simular falta de espaço e interrupção durante a troca.
- Confirmar a cópia de rollback e integridade do banco após reinício.
- Verificar crescimento das cópias antigas para definir retenção.

## 8. Diagnósticos e Sistema

- Ping, DNS e traceroute para IP e nome válidos.
- Rejeitar alvos com opções/comandos, espaços ou caracteres inválidos.
- Confirmar timeout e limite de saída.
- Testar conectividade sem Internet e com DNS indisponível.
- Confirmar versão, build, commit, kernel, arquitetura, serviços e sysctls reais.
- Confirmar que uma queda do Net-Daemon mostra `Indisponível`, nunca verde.

## 9. Logs para retorno

```bash
sudo journalctl \
  -u secentral-manager \
  -u secentral-netdaemon \
  -u secentral-dhcp \
  -u unbound \
  -u suricata \
  --since boot --no-pager > secentral-backend-journal.log

systemd-analyze security secentral-manager.service \
  > secentral-manager-security.log
systemd-analyze security secentral-netdaemon.service \
  > secentral-netdaemon-security.log
```

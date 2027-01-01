# Configurações: backend, API e segurança

Este documento descreve o fechamento funcional da tela **Configurações** do
SECENTRAL 0.1.0. A implementação mantém o Manager sem privilégios e envia toda
operação de sistema ao Net-Daemon por IPC autenticado pelo socket Unix local.

## Estado por guia

| Guia | Backend concluído | Principais recursos |
|---|---:|---|
| Geral | Sim | modo Host/Gateway, hostname, domínio, idioma, fuso e retenção |
| Serviços | Sim | estado systemd, iniciar/parar serviços opcionais e reinícios seguros |
| Segurança | Sim | usuários, perfis, suspensão, redefinição e troca obrigatória de senha, sessão e logout |
| Manutenção | Sim | DNS, nftables persistido, SQLite, expurgo, conntrack, reinício coordenado e backup criptografado |
| Rede | Sim | ping, consulta DNS, traceroute e testes de conectividade |
| Sistema | Sim | SO, kernel, arquitetura, uptime, CPU, componentes e parâmetros sysctl |

## Contrato HTTP

Todas as rotas abaixo exigem sessão autenticada em cookie `HttpOnly`. Rotas de
alteração também passam pela validação de mesma origem e pelo controle de
perfil.

### Geral

- `GET /api/settings/general`
- `PUT /api/settings/general` — administrador

O `PUT` valida os dados, confirma atribuições de interface compatíveis com o
modo, persiste a configuração e pede ao Net-Daemon para aplicar hostname, fuso
e ambiente de inicialização. Se a aplicação privilegiada falhar, os valores
persistidos são revertidos. Mudança de modo reinicia o Net-Daemon de forma
adiada, depois de responder à API.

### Serviços

- `GET /api/system/services`
- `POST /api/system/services/{id}/{action}` — administrador (`start`, `stop` ou `restart`)

Os nomes de serviços são resolvidos por uma allowlist fixa. O frontend nunca
envia um nome de unit diretamente ao `systemctl`. O serviço nftables não pode
ser iniciado ou parado genericamente: a política é reaplicada a partir das
regras persistidas pelo SECENTRAL.

### Usuários e sessão

- `GET /api/settings/users` — administrador
- `POST /api/settings/users` — administrador
- `PUT /api/settings/users/{id}` — administrador
- `PATCH /api/settings/users/{id}/status` — administrador
- `POST /api/settings/users/{id}/password` — administrador
- `DELETE /api/settings/users/{id}` — administrador
- `GET /api/settings/session`
- `POST /api/settings/session/password`
- `POST /api/auth/activity`
- `POST /api/auth/refresh`
- `POST /api/auth/logout`

Proteções implementadas:

- contas suspensas, bloqueadas ou removidas não autenticam;
- access e refresh tokens carregam `auth_version`, tipo e JTI aleatório e são
  revalidados no banco;
- somente o hash do JTI do refresh é persistido; a rotação é de uso único e a
  reutilização de um refresh consumido revoga a família de sessão;
- a sessão expira após 15 minutos sem atividade humana; o instante é persistido
  no backend e polling de métricas não renova o prazo;
- atividade recente mantém a sessão sem interromper formulários longos; access
  tokens continuam curtos e são rotacionados entre abas sem expor credenciais;
- alteração de perfil, status ou senha revoga todas as sessões anteriores;
- logout revoga a família de tokens, inclusive quando o access token expirou;
- novos usuários e redefinições administrativas usam senha temporária e exigem
  troca no primeiro acesso;
- o último administrador ativo não pode ser removido, suspenso ou rebaixado;
- o usuário não pode excluir, suspender ou bloquear a própria conta;
- falhas de login têm buckets independentes por IP de origem e por conta, além
  do bloqueio progressivo persistente;
- login registra data, hora e endereço de origem;
- alterações administrativas relevantes geram auditoria persistente;
- senhas bcrypt novas usam custo 12 e são limitadas a 72 bytes, evitando
  truncamento/erro silencioso no algoritmo.

A superfície web administrativa é única: `/app` exige sessão válida;
`/dashboard` e `/dashboard.html` foram removidos e respondem `404`. O login
público usa somente assets explicitamente autorizados, a CSP não permite
JavaScript inline e as respostas de API autenticada usam `Cache-Control:
no-store`.

### Manutenção e backup

- `POST /api/settings/maintenance/{action}` — administrador
- `GET /api/settings/backup` — administrador
- `POST /api/settings/backup/export` — administrador
- `POST /api/settings/backup/import` — administrador

Ações aceitas:

- `dns-cache`;
- `nft-reload`;
- `db-optimize`;
- `logs-purge`;
- `conntrack-flush`;
- `restart-all`.

O backup é uma cópia consistente e sanitizada do SQLite, criptografada com
AES-256-GCM. A chave é derivada da frase secreta com scrypt; a frase não é
armazenada. A restauração valida formato, criptografia, hash, `quick_check`,
tabelas obrigatórias, estados de usuários e a existência de administrador
ativo. A troca do banco é atômica, mantém cópia de rollback e revoga todas as
sessões presentes no arquivo restaurado.

### Diagnósticos

- `POST /api/settings/diagnostic/ping` — operador ou administrador
- `POST /api/settings/diagnostic/dns` — operador ou administrador
- `POST /api/settings/diagnostic/traceroute` — operador ou administrador
- `POST /api/settings/connectivity` — operador ou administrador

Alvos são validados antes de alcançar os comandos do sistema. O Net-Daemon
aplica timeout e limite de saída para impedir processos ou respostas sem
controle.

### Sistema e atualizações

- `GET /api/settings/system`
- `GET /api/settings/kernel`
- `GET /api/settings/components`
- `GET /api/system/updates`
- `POST /api/system/updates/check` — operador ou administrador

A atualização forçada dos índices APT ocorre somente no Net-Daemon. A leitura é
cacheada no Manager e uma trava impede múltiplas atualizações simultâneas.

## Limites de privilégio

O Manager continua sem capabilities e com `NoNewPrivileges=yes`. Ele pode ler
informações não privilegiadas, consultar o banco e conversar com o socket IPC.
Somente o Net-Daemon executa:

- `systemctl`;
- `hostnamectl` e `timedatectl`;
- `apt-get`/`apt`;
- `unbound-control`;
- `conntrack`;
- operações de rede e nftables.

Cada ação IPC possui payload tipado, validação e allowlist. Não existe endpoint
que aceite comandos shell ou nomes arbitrários de serviços.

## Validações de segurança do pacote

Além dos contratos funcionais existentes,
`scripts/check-auth-panel-hardening.py` impede regressões na remoção do
dashboard legado, CSP, cache de API, rotação de refresh, limitação de login,
resolução de IP atrás de proxy, política bcrypt e restrição da porta de gestão.
O pacote também deve passar por `gofmt`, `bash -n installer/install.sh` e pelos
verificadores de frontend incorporado. O teste integral `go test ./...` deve
ser executado com o toolchain declarado em `go.mod` e as dependências do módulo
disponíveis.

## Testes obrigatórios na VM

Antes de publicar como beta, executar em uma VM Debian/Ubuntu compatível:

1. salvar Geral em Host e Gateway, incluindo reinício e persistência;
2. confirmar hostname, fuso e `/etc/secentral/daemon.env` após reboot;
3. iniciar, parar e reiniciar os serviços permitidos;
4. testar suspensão, bloqueio, rebaixamento, exclusão e redefinição de senha;
5. confirmar invalidação de access e refresh tokens em cada alteração;
6. testar bloqueio progressivo de login e recuperação da conta;
7. exportar backup, restaurar, testar frase errada e arquivo corrompido;
8. interromper uma restauração para validar rollback do SQLite;
9. executar todas as ações de manutenção e revisar o journal do Net-Daemon;
10. testar ping, DNS, traceroute, HTTPS e atualização APT sem Internet;
11. executar `go test ./...`, `./scripts/verify.sh` e o instalador em modo
    Gateway.

## Origem dos dados apresentados na Config

A tela não usa estados simulados para representar a máquina:

- o cabeçalho obtém versão, hostname, sistema e arquitetura em
  `GET /api/settings/system`;
- a bolinha e o rótulo de saúde são calculados a partir do Manager,
  Net-Daemon e da existência real da tabela `inet secentral` no kernel;
- a lista de serviços vem do systemd, consultado pelo Net-Daemon;
- componentes são detectados com `LookPath`, execução limitada de `--version`
  e verificação do executável do próprio Manager;
- parâmetros do kernel são lidos por `sysctl`;
- sessão, usuários, backup e manutenção consultam seus respectivos endpoints.

Quando uma consulta falha, a interface mostra `Indisponível`, `Desconhecido`,
`—` ou um alerta de carregamento. Ela não troca uma falha por um valor verde.
Alvos iniciais de ping, DNS, traceroute e conectividade são apenas sugestões
editáveis de diagnóstico; os resultados começam como pendentes e só mudam após
uma execução real.

A versão do produto possui uma única fonte em `VERSION`. O Makefile e o
instalador injetam versão, data de build e commit no Manager por `ldflags`; em
uma compilação sem metadados, o runtime informa explicitamente
`development`, em vez de inventar uma versão de produção.

## Auditoria de integridade de 2026-08-04

A revisão de backend adicionou serialização das operações globais da Config,
seleção determinística e validação de papéis Host/WAN/LAN, rollback completo da
mudança de modo e proteção SQL atômica do último administrador. O fallback
`admin/admin` foi removido e o alvo de desenvolvimento deixou de usar JWT fixo.

A matriz detalhada, as limitações do ambiente e os riscos ainda abertos estão
em [Auditoria de backend, build e integridade](../reports/backend-integrity-audit-2026-08-04.md).
O roteiro para confirmação em Gateway está em
[Checklist de backend e Config na VM](../testing/backend-integrity-vm-checklist.md).

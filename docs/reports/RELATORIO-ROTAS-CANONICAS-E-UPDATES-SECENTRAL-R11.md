# SECENTRAL R11 — rotas canônicas de serviços e consulta de atualizações

Data: 5 de agosto de 2026
Base de integração: SECENTRAL R10 — correlação DNS

## Objetivo

Esta revisão elimina caminhos HTTP paralelos para iniciar, parar ou reiniciar
serviços gerenciados e corrige o tratamento da consulta de atualizações APT.

A regra arquitetural passa a ser:

```text
qualquer tela do frontend
        ↓
POST /api/system/services/{id}/{action}
        ↓
coordenador único do Manager
        ↓
controlador especializado do domínio
        ↓
IPC tipado para o Net-Daemon
```

Os identificadores aceitos são fechados por allowlist. O frontend nunca envia
um nome arbitrário de unit do systemd.

## Rotas de serviços

### Rota canônica

```http
GET  /api/system/services
POST /api/system/services/{id}/{action}
```

Ações HTTP aceitas:

- `start`
- `stop`
- `restart`

### Rotas paralelas removidas

```text
POST /api/dns/start
POST /api/dns/stop
POST /api/ids/start
POST /api/ids/stop
POST /api/settings/services/{id}/toggle
POST /api/settings/services/{id}/restart
```

### Convergência por serviço

#### Unbound

As telas DNS e Config chamam a mesma rota. O coordenador delega ao
`DNSHandler.ControlService`, que:

- carrega a configuração DNS persistida;
- gera/aplica o estado gerenciado;
- executa o fluxo completo de início/parada/reinício;
- mantém a tomada do resolvedor e a integração dnstap.

#### Suricata

As telas IDS/IPS e Config chamam a mesma rota. O coordenador delega ao
`SuricataHandler.ControlService`, que:

- carrega e normaliza a configuração persistida;
- detecta/valida a interface;
- valida YAML e regras;
- carrega a política de firewall;
- aplica o fluxo seguro do Net-Daemon;
- preserva o rollback da integração NFQUEUE;
- persiste o estado efetivamente aplicado.

A Config não pode mais executar apenas `systemctl start suricata`.

#### DHCP

A tela Config chama o mesmo controlador de estado desejado da tela Rede. O
`NetworkHandler.ControlDHCP`:

- carrega a configuração persistida;
- valida o modo e os papéis das interfaces;
- valida escopos e reservas;
- aplica a configuração pelo Net-Daemon;
- persiste somente após aplicação bem-sucedida;
- restaura o estado anterior se a persistência falhar.

A Config não pode mais ligar o serviço com uma configuração antiga ou inválida.

#### Serviços centrais

Manager e Net-Daemon aceitam somente `restart` pela interface. A resposta HTTP
é enviada antes do reinício adiado. nftables não possui controle genérico; as
regras são reaplicadas a partir da política persistida.

### Reiniciar todos

A manutenção `restart-all` agora:

1. reconcilia somente os serviços opcionais que já estão ativos;
2. usa os controladores especializados de Unbound, Suricata e DHCP;
3. solicita ao Net-Daemon o reinício adiado dos serviços centrais por uma ação
   IPC dedicada;
4. não executa um laço de `systemctl restart` sobre serviços heterogêneos.

O Net-Daemon rejeita tentativas de usar `control_service` diretamente para
Unbound, Suricata ou DHCP.

## Consulta de atualizações do sistema

### Diagnóstico da R10

O endpoint era:

```http
POST /api/system/updates/check
```

O Manager já delegava a operação ao Net-Daemon por IPC. Porém, o comportamento
possuía quatro fragilidades:

1. qualquer falha de `apt-get update` encerrava toda a consulta com HTTP 503;
2. a mensagem detalhada era substituída por um erro genérico;
3. os timeouts do IPC eram pequenos para atualização de índices;
4. o sandbox do serviço não documentava explicitamente toda a superfície de
   escrita necessária ao APT.

Por isso, bloqueio do dpkg, indisponibilidade temporária de mirror, timeout,
restrição do sandbox ou erro de índice apareciam da mesma forma no navegador:
`Não foi possível consultar as atualizações do sistema.`

### Correções da R11

O Net-Daemon usa exclusivamente executáveis fixos e allowlisted:

```text
/usr/bin/apt
/usr/bin/apt-get
```

A execução recebe ambiente controlado e opções limitadas:

- `DEBIAN_FRONTEND=noninteractive`;
- locale `C`;
- `DPkg::Lock::Timeout=30`;
- duas tentativas de download;
- timeout HTTP/HTTPS de 20 segundos;
- `APT::Update::Error-Mode=any`;
- saída limitada para impedir respostas sem controle.

O comportamento passa a ser:

- falha somente na atualização dos índices: retorna HTTP 200 usando os índices
  existentes, com `stale=true` e `warning`;
- falha ao listar pacotes, mas há cache anterior: retorna o último resultado com
  aviso de dados antigos;
- falha ao listar pacotes sem cache: retorna 503 com detalhe limitado e útil;
- falha ao detectar kernel ou classificar atualizações de segurança: preserva a
  lista principal e acrescenta aviso;
- somente uma consulta é executada por vez no Manager e no Net-Daemon.

O timeout IPC da consulta forçada foi ampliado para 5 minutos e 15 segundos.

### Resposta esperada

Exemplo com sucesso total:

```json
{
  "total": 4,
  "security": 2,
  "kernel": "6.x.y-amd64",
  "packages": [],
  "checked_at": "2026-08-05T23:00:00Z",
  "refreshed": true
}
```

Exemplo com mirror temporariamente indisponível, mas índices locais utilizáveis:

```json
{
  "total": 4,
  "security": 2,
  "kernel": "6.x.y-amd64",
  "packages": [],
  "checked_at": "2026-08-05T23:00:00Z",
  "refreshed": false,
  "stale": true,
  "warning": "não foi possível atualizar os índices APT; usando os índices existentes: ..."
}
```

## Correção adicional do instalador Go

A detecção de compilador agora consulta cada candidato com
`GOTOOLCHAIN=local`. Isso impede que um executável Go 1.24 seja identificado
falsamente como 1.25 por causa do download automático de toolchain.

O instalador também procura o GOROOT do usuário que chamou `sudo`, permitindo
reutilizar o toolchain Go 1.25+ instalado no cache do usuário quando apropriado.

## Frontend

Foi criado um cliente compartilhado:

```text
webui/src/shared/api/managedServices.ts
```

DNS, IDS/IPS e Config usam esse mesmo cliente. A Config envia ações explícitas
`start` ou `stop`; não existe mais uma rota `toggle` sujeita a estado defasado.

Os assets incorporados foram atualizados e receberam novos hashes para evitar
reutilização de chunks antigos pelo navegador.

## Arquivos principais alterados

- `cmd/manager/main.go`
- `cmd/manager/api_updates.go`
- `cmd/netdaemon/main.go`
- `internal/api/settings.go`
- `internal/api/handlers.go`
- `internal/api/ids.go`
- `internal/api/network.go`
- `internal/ipc/client.go`
- `internal/model/settings.go`
- `configs/systemd/secentral-netdaemon.service`
- `installer/install.sh`
- `webui/src/shared/api/managedServices.ts`
- APIs/composables de DNS, IDS/IPS, Config e Dashboard
- verificadores de integridade e testes do instalador
- assets incorporados do frontend

## Validações locais executadas

Passaram:

- 88 rotas backend, sendo 83 APIs;
- 71 chamadas frontend correspondentes em método e caminho;
- 19 rotas de Config/Sistema com RBAC esperado;
- 35 ações IPC do Manager presentes no dispatcher do Net-Daemon;
- ausência das rotas paralelas antigas;
- convergência de Unbound, Suricata e DHCP para controladores especializados;
- proteção de `restart-all`;
- invariantes da tela Conexões e promoção DNS;
- paridade do frontend legado/promovido;
- runtime do navegador totalmente local;
- dois temas e superfícies críticas de contraste;
- carregamento assíncrono em dez chunks;
- sintaxe de todos os JavaScript incorporados;
- sintaxe dos scripts shell;
- testes do detector de toolchain Go do instalador;
- testes locais dos pacotes Go sem dependências externas disponíveis no cache.

## Limitações da validação local

O ambiente desta revisão não possui acesso DNS ao proxy de módulos Go e não
contém todos os módulos externos em cache. Por isso, `go test ./...` e os testes
reais de APT/systemd precisam ser executados na VM Debian 13.

A correção elimina as causas arquiteturais identificadas, mas a causa exata do
503 original só pode ser confirmada pelo journal e pela resposta detalhada da
R11 na VM. O comportamento antigo transformava várias falhas diferentes no
mesmo erro genérico.

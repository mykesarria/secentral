# SECENTRAL R12.2 — correções operacionais de Dashboard, Unbound e Conexões

## Escopo

Esta revisão parte da R12.1 buildfix e corrige três regressões observadas em uma
VM Linux Mint 22.3/Ubuntu Noble:

1. Dashboard indisponível por dependência JavaScript incorporada ausente;
2. Unbound funcional, mas incapaz de assumir o caminho DNS efetivo do sistema;
3. perda de precisão da tela Conexões em hostnames PTR sintéticos e sessões TCP
   de entrada cujo tuple do conntrack aparece invertido.

A revisão não altera rotas HTTP, ações IPC, SQL, schema, RBAC nem o contrato
canônico de controle de serviços.

## 1. Dashboard e grafo de módulos

### Diagnóstico

O chunk incorporado `DashboardView-DYU9VzEf.js` importava:

```text
./useIdsIps-gDJy4czP.js
```

O pacote continha somente:

```text
useIdsIps-r11-dfdd68fbd2f0.js
```

Como o arquivo solicitado não existia, o fallback SPA respondia `index.html`
com HTTP 200. O navegador rejeitava o conteúdo por ser `text/html` em vez de um
módulo JavaScript.

### Correções

- incluído o módulo compatível com o nome exato esperado pelo Dashboard;
- recursos inexistentes em `/app/assets`, `/app/vendor` e `/app/generated`
  passam a retornar HTTP 404, sem fallback HTML;
- adicionado `cmd/manager/asset_graph_test.go`, executado por `go test` durante
  a compilação do instalador;
- adicionado `npm run check:asset-graph` e o alvo
  `make frontend-assets-check`;
- a verificação percorre todos os imports relativos dos módulos incorporados e
  falha quando uma dependência estiver ausente.

## 2. Unbound e systemd-resolved

### Diagnóstico

O Unbound iniciava, respondia em `127.0.0.1:53`, resolvia upstream e conectava ao
socket dnstap. O problema estava depois do start: NetworkManager mantinha o DNS
recebido por DHCP na interface `enp1s0`, enquanto o SECENTRAL configurava apenas
o valor global de `systemd-resolved`.

Estado efetivo observado:

```text
Global:
Link 2 (enp1s0): 192.168.122.1
```

Assim, a consulta normal do sistema não atravessava o Unbound. O contador
permanecia `0 -> 0`, a validação corretamente recusava o falso sucesso e fazia
rollback do serviço.

### Correções

Depois de iniciar `systemd-resolved` e preparar o stub, o Net-Daemon configura a
interface efetiva:

```text
resolvectl dns <interface> 127.0.0.1
resolvectl domain <interface> ~.
resolvectl default-route <interface> yes
resolvectl flush-caches
```

A interface é:

- `SECENTRAL_IFACE` em modo Host;
- `SECENTRAL_WAN_IFACE` em modo Gateway.

A verificação deixou de aceitar apenas a existência do arquivo de drop-in. Com
`resolvectl` disponível, ela exige simultaneamente:

- DNS local `127.0.0.1` ou `::1` na interface selecionada;
- domínio de roteamento `~.` na mesma interface;
- aumento real do contador de consultas do Unbound após uma consulta NSS única.

Ao parar ou reverter uma ativação:

```text
resolvectl revert <interface>
```

é executado antes da remoção do drop-in e do restart do
`systemd-resolved`. O rollback de `/etc/resolv.conf` permanece preservado.

Foram adicionados testes para os formatos de saída de `resolvectl dns` e
`resolvectl domain`.

## 3. Precisão da tela Conexões

### 3.1 PTR sintético `_gateway`

O nome `_gateway` vinha de uma resolução PTR/NSS de baixa confiança para o IP do
gateway virtual. Ele não é o hostname real do equipamento remoto e não deve ser
usado como domínio ou identidade bloqueável.

Agora nomes PTR são descartados quando:

- começam com `_`;
- são `localhost`, `localhost.localdomain` ou terminam em `.localhost`;
- são apenas um endereço IP;
- estão vazios.

Nomes PTR normais, como `host.example` ou `gateway.lan`, continuam aceitos com
confiança `low`.

### 3.2 Sessão SSH classificada como saída

A captura mostrou um fluxo pertencente a `sshd` com porta local 22, mas o tuple
entregue pelo conntrack estava orientado como:

```text
192.168.122.10:22 -> 192.168.122.1:36494
```

A classificação puramente baseada no primeiro tuple o marcou como saída e
produziu o serviço incorreto `TCP/36494`.

O Net-Daemon agora consulta `/proc/net/tcp*` e verifica se a porta local pertence
a um socket TCP em escuta, incluindo listeners vinculados a `0.0.0.0` ou `::`.
Quando um fluxo Host inicialmente classificado como saída usa uma porta local em
escuta, ele é corrigido para:

```text
direção: inbound
service_port: porta local
```

Exemplo esperado para o caso observado:

```text
Entrada · SSH · porta de serviço 22
```

Fluxos clientes com porta efêmera e sem listener permanecem como saída.

### 3.3 Hostname do equipamento protegido

A API de Conexões passou a preencher `local_host` com o hostname real do sistema.
A tabela usa esse valor abaixo do endpoint local no modo Host, em vez do texto
genérico “este equipamento”.

O campo `domain` continua reservado para a identidade DNS do destino/peer. O
hostname local não é copiado para `domain`, evitando falsa correlação.

## 4. Arquivos principais alterados

- `cmd/manager/spa.go`
- `cmd/manager/spa_test.go`
- `cmd/manager/asset_graph_test.go`
- `cmd/manager/web/app/assets/useIdsIps-gDJy4czP.js`
- `cmd/manager/web/app/assets/ConnectionsView-r10-8eba30c5cfd1.js`
- `cmd/netdaemon/unbound_system.go`
- `cmd/netdaemon/unbound_system_test.go`
- `internal/netlink/conntrack.go`
- `internal/netlink/conntrack_test.go`
- `internal/netlink/process.go`
- `internal/netlink/process_test.go`
- `internal/api/connections.go`
- `internal/api/connections_test.go`
- `webui/src/features/connections/ConnectionsView.vue`
- `webui/src/features/connections/connections.utils.ts`
- `webui/src/features/connections/types.ts`
- `webui/tools/build/check-asset-graph.mjs`
- `scripts/check-connections-integrity.py`
- `scripts/verify.sh`
- `Makefile`

## 5. Validações locais executadas

Passaram:

- 88 rotas backend, sendo 83 APIs;
- 71 chamadas frontend correspondentes;
- 19 rotas Config/Sistema com RBAC esperado;
- 35 ações IPC com dispatcher;
- controladores canônicos de Unbound, Suricata e DHCP;
- integridade da tela Conexões e da promoção DNS;
- preservação de rotas, IPC, SQL e modelos;
- verificação do grafo completo dos assets incorporados;
- sintaxe de todos os JavaScript incorporados;
- `gofmt` de `cmd` e `internal`;
- sintaxe dos scripts shell;
- documentação e inventários estruturais.

## 6. Limites da validação local

O ambiente de preparação possui Go 1.23.2, enquanto o projeto exige Go 1.25 ou
superior, e não possui acesso ao proxy de módulos. Por isso, a suíte integral,
`go vet`, o race detector, o build dos binários e um build Vue limpo precisam ser
executados na VM com Go 1.26 e dependências disponíveis.

A R12.2 deve ser tratada como candidata até completar o checklist da VM.

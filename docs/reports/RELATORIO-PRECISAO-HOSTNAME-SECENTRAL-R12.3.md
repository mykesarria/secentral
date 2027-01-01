# SECENTRAL R12.3 — precisão de hostname e identidade de conexões

## 1. Escopo

Esta revisão corrige exclusivamente a identificação apresentada pela tela **Conexões** e pelo CSV exportado. Não altera regras de firewall, ações IPC, rotas HTTP, schema SQL, configuração de Unbound, configuração de Suricata, DHCP, DOM global ou CSS.

A R12.3 parte da R12.2, que já havia corrigido o asset do Dashboard, a tomada do resolvedor pelo Unbound, o descarte inicial de PTRs sintéticos e a direção de conexões SSH.

## 2. Evidência do problema

O CSV fornecido continha 88 fluxos. Nenhum possuía confiança DNS média ou alta e 52 linhas exibiam `_gateway`. As conexões recebidas na porta 8080 apresentavam o endereço remoto `192.168.122.1`, mas o nome exibido era o alias sintético `_gateway` com origem `ptr` e confiança `low`.

O backend já conhecia o processo local de algumas conexões, porém a tabela e o CSV não aproveitavam integralmente `process_pid`, `process_uid`, `process_name` e `process_user`.

## 3. Correções implementadas

### 3.1 Separação entre hostname e domínio

A API passou a expor campos independentes:

- `remote_host`;
- `remote_host_source`;
- `remote_host_confidence`;
- `remote_host_observed_at`;
- `local_host`;
- `domain`, `dns_source` e `dns_confidence` continuam reservados ao destino DNS.

Os campos são aditivos. Nenhuma rota foi modificada.

### 3.2 Índice de identidades

Foi criado `internal/api/connection_identity.go`, responsável por combinar:

- reservas DHCP;
- leases DHCP ativos;
- vizinhos ARP/NDP;
- IP/MAC do inventário de dispositivos;
- nomes definidos manualmente;
- PTR reverso apenas como último fallback.

A prioridade é:

1. manual;
2. reserva DHCP;
3. lease DHCP;
4. hosts;
5. mDNS/LLMNR/NetBIOS;
6. inventário de rede;
7. PTR.

Uma identidade mais fraca não substitui uma mais forte. O nome manual também preserva capitalização e espaços.

### 3.3 Rejeição de nomes falsos

São descartados:

- nomes vazios;
- nomes iniciados por `_`, incluindo `_gateway` e `_localdnsstub`;
- `localhost`, `localhost.localdomain` e sufixos `.localhost`;
- endereços IPv4/IPv6 devolvidos como se fossem nome;
- nomes acima do limite DNS.

Quando não houver nome legítimo, o IP permanece visível e a interface informa `Nome não identificado`.

### 3.4 Atualização em segundo plano

O Manager inicia `StartHostIdentityWorker` junto com os demais workers. O índice é atualizado a cada 15 segundos usando contratos existentes:

- IPC `GetNetworkState` já existente;
- `LoadDHCPConfig` já existente;
- `ListNetworkDevices` já existente.

Não foi criada ação IPC. Não existe varredura ativa da rede. Erros transitórios não limpam o último índice válido.

### 3.5 Fluxos ao vivo

`FetchSnapshot` agora:

- mantém `domain` apenas para correlação DNS de saída;
- enriquece `remote_host` de forma independente;
- preserva a melhor identidade durante a vida do fluxo;
- apresenta `local_host` em todos os fluxos;
- mantém processo, usuário e PID já descobertos pelo backend.

### 3.6 Histórico sem migração SQL

O schema não mudou. `FlowLogger` grava:

- domínio quando houver correlação DNS;
- caso contrário, a melhor identidade do endpoint e sua origem no campo legado.

Ao ler o histórico, o Manager separa novamente hostname e domínio. PTR sintético antigo é descartado e não volta à tela.

### 3.7 Frontend

A tabela passou a mostrar:

- **Dispositivo remoto**: hostname ou IP;
- endpoint IP:porta em linha secundária quando houver hostname;
- `Nome não identificado` quando o IP for o único identificador;
- origem e confiança do hostname;
- **Domínio / serviço** em coluna independente.

A busca inclui hostname remoto, origem, hostname local, processo e usuário. A ordenação por destino usa primeiro o hostname e depois o IP.

Os detalhes incluem:

- hostname remoto;
- origem e confiança;
- hostname local;
- processo, usuário e PID;
- domínio DNS separado.

### 3.8 Exportação CSV

Foram adicionadas as colunas:

- `RemoteHost`;
- `RemoteHostSource`;
- `RemoteHostConfidence`;
- `LocalHost`;
- `DNSObservedAt`;
- `ProcessPID`;
- `ProcessUID`;
- `ProcessName`;
- `ProcessUser`.

`_gateway` e outros aliases sintéticos não são exportados como hostname ou domínio real.

### 3.9 Asset compilado

O chunk compilado da tela Conexões foi atualizado para refletir a fonte TypeScript/Vue. O chunk e o entrypoint receberam nomes novos com hash para evitar cache de navegador. O import map e o shim estável foram atualizados.

## 4. Arquivos adicionados

- `internal/api/connection_identity.go`;
- `internal/api/connection_identity_test.go`;
- `docs/architecture/connection-identity.md`;
- `docs/reference/contracts/r12.3-host-identity-frontend.json`;
- `webui/tools/behavior/check-connections-identity.mjs`;
- este relatório.

## 5. Arquivos modificados

- `internal/api/connections.go`;
- `cmd/manager/flowlogger.go`;
- `cmd/manager/main.go`;
- `webui/src/features/connections/types.ts`;
- `webui/src/features/connections/connections.utils.ts`;
- `webui/src/features/connections/useConnections.ts`;
- `webui/src/features/connections/ConnectionsView.vue`;
- `scripts/check-connections-integrity.py`;
- `scripts/check-preserved-contracts.py`;
- `scripts/verify.sh`;
- `webui/package.json`;
- assets incorporados da tela Conexões e entrypoint;
- inventário gerado de rotas, devido ao deslocamento de linhas no `main.go`.

## 6. Compatibilidade e risco

- rotas HTTP: inalteradas;
- métodos HTTP e RBAC: inalterados;
- ações IPC: inalteradas;
- payloads IPC: inalterados;
- SQL e migrações: inalterados;
- regras de firewall: inalteradas;
- lifecycle dos serviços: inalterado;
- CSS: inalterado;
- campos JSON: apenas adições compatíveis.

## 7. Validações executadas

Passaram neste ambiente:

- 88 rotas backend, 83 APIs;
- 71 chamadas frontend correspondentes;
- 19 rotas Settings com RBAC esperado;
- 35 ações IPC com dispatcher;
- contratos canônicos de serviços e APT;
- snapshot de API, IPC e SQL;
- preservação do restante do frontend;
- layout da fonte;
- inventários arquiteturais;
- invariantes de Conexões, DNS e hostname;
- teste comportamental do normalizador compilado;
- rejeição de `_gateway` e `_localdnsstub`;
- separação de hostname e domínio;
- compatibilidade com histórico legado;
- typecheck dos arquivos TypeScript de Conexões usando TypeScript 5.8.3 e declarações de Vue controladas;
- parsing dos 112 arquivos Go;
- testes isolados do novo índice de identidade e do pacote `model`;
- `gofmt`;
- sintaxe de todos os assets JavaScript;
- grafo completo de assets;
- dez chunks assíncronos;
- runtime local, paridade e dois temas;
- sintaxe shell e Python;
- testes do instalador para Go e conflito de porta.

## 8. Limitações da validação local

A suíte integral não pôde ser executada aqui porque o ambiente possui Go 1.23.2 e não consegue baixar o toolchain exigido pelo `go.mod`. O registro npm disponível também não forneceu `vue-tsc@3.3.8`, impedindo um build Vue limpo.

Por isso, ainda precisam ser executados na VM:

```bash
go test ./...
go test -race ./...
go vet ./...
cd webui && npm ci && npm run build
```

O asset incorporado foi validado por sintaxe, grafo e teste comportamental, mas o build limpo da fonte permanece obrigatório para homologação.

## 9. Resultado esperado na VM

Conexão SSH com identidade DHCP conhecida:

```text
notebook-ti
192.168.122.50:44890
DHCP · high
```

Conexão sem identidade conhecida:

```text
192.168.122.50
Nome não identificado
```

Acesso à interface web vindo do gateway, sem hostname legítimo:

```text
192.168.122.1
Nome não identificado
```

Nunca:

```text
_gateway
```

## 10. Estado da revisão

A R12.3 é candidata à validação na VM. Ela não deve ser chamada de homologada até concluir compilação limpa, testes Go, build Vue e teste funcional com ping, SSH, porta 8080, DHCP e exportação CSV.

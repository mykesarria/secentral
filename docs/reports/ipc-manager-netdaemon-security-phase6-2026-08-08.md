# SECENTRAL — Fase 6: IPC / Manager / Net-Daemon / segurança

Data: 2026-08-08

## Escopo

A Fase 6 foi deliberadamente conservadora. O objetivo não foi redesenhar a
arquitetura, mas confirmar e endurecer a fronteira privilegiada que já existe:

`Browser -> Manager (secentral) -> UDS -> Net-Daemon (root) -> kernel/systemd`

Foram auditados framing, autenticação local, permissões, deadlines, ações IPC,
controle de serviços, operações privilegiadas, rollback e mensagens de erro.

## Ajuste aprovado antes da Fase 6 — política do Firewall

A imutabilidade introduzida na Fase 4 para os IDs `def-ssh` e `def-web` foi
removida. Ela era uma política de conveniência transformada indevidamente em
invariante do sistema.

A regra atual é semântica:

- `system_match != ""`: regra estrutural imutável;
- `def-ssh`, `def-web` e qualquer outra regra sem `system_match`: política
  administrável normalmente.

As regras estruturais atuais são loopback e established/related (`def-lo`,
`def-est` e `def-fwd-est`). `def-ssh` e `def-web` voltaram à ordenação comum do
firewall e não são inseridas antes das blocklists. Se presentes e habilitadas,
continuam sendo reconhecidas apenas para o bypass NFQUEUE de gerenciamento que
já existia antes da Fase 4.

O `DELETE /api/firewall/rules/{id}` foi alinhado ao restante do CRUD e agora
aceita `operator`; a proteção de `system_match` continua no backend.

## IPC — estado preservado

Foram preservadas as garantias já corretas:

- socket Unix criado como `0660`;
- diretório runtime controlado pelo systemd;
- `SO_PEERCRED` além da permissão de grupo;
- somente UID do Manager configurado ou root é aceito;
- payloads privilegiados são structs JSON e usam `DisallowUnknownFields`;
- um socket novo por request, sem sessão IPC multiplexada;
- UUID de correlação criado no Manager e ID de resposta conferido;
- nenhuma ação IPC nova: permanecem 35 ações Manager/Net-Daemon.

## Framing endurecido

O daemon anteriormente podia concluir o frame na primeira quebra de linha. Um
segundo documento enviado depois da primeira linha não era executado, pois a
conexão era encerrada após uma ação, mas também não era comprovadamente
rejeitado. A documentação prometia uma garantia mais forte que a implementação.

Agora o Manager faz `CloseWrite()` e o daemon consome o write-side completo com
limite de 4 MiB. Só depois valida exatamente um documento JSON. Campos extras e
um segundo documento são rejeitados antes do dispatch root.

A resposta recebeu a garantia simétrica no Manager:

- limite de 32 MiB;
- `DisallowUnknownFields`;
- exatamente um documento JSON;
- ID deve ser igual ao request enviado.

## Deadline e cancelamento

`DialContext` por si só não cancela leitura/escrita depois da conexão. O client
agora aplica o menor deadline entre o timeout da ação e o deadline do caller, e
um cancelamento do contexto força o deadline do socket para interromper I/O
bloqueado.

As principais ações mutáveis agora têm timeouts explícitos. O limite do daemon
fica deliberadamente menor que o limite normal do Manager para deixar margem de
resposta. Exemplos:

| ação | daemon | Manager |
|---|---:|---:|
| `apply_rules` | 40 s | 45 s |
| `apply_nat` | 12 s | 15 s |
| alterações de interface | 12 s | 15 s |
| `apply_general_settings` | 17 s | 20 s |
| `control_service` | 17 s | 20 s |
| `update_blocklists` | 110 s | 120 s |
| `apply_suricata` / `start_suricata` | 130 s | 150 s |
| `update_suricata_rules` | 9m30s | 10 min |
| `get_system_updates` | 5 min | 5m15s |

Ações de telemetria comuns ficam com limite curto no daemon. O objetivo é evitar
o cenário normal em que o Manager declara timeout enquanto o daemon ainda tem
mais de um minuto para iniciar/concluir uma mutação.

## Auditoria das ações privilegiadas

Ações mutáveis e operações de segurança relevantes são registradas no journal
do Net-Daemon com:

- `req_id`;
- `action`;
- `ok`;
- `duration_ms`;
- erro, quando houver.

O payload não é incluído no log. Leituras de alta frequência como métricas,
conntrack e runtime do IDS são excluídas do nível INFO para não transformar a
auditoria em ruído.

## Controle de serviços

Não foi necessário refatorar o controlador. A auditoria confirmou:

- `systemctl` recebe argumentos separados, não shell strings;
- o nome do serviço precisa existir em `allowedServices`;
- nftables não pode ser controlado pelo caminho genérico;
- Unbound, Suricata e DHCP recusam o controlador genérico e exigem seus fluxos
  especializados;
- Manager e Net-Daemon não podem ser simplesmente parados pela interface;
- reinícios dos componentes centrais continuam diferidos para que a resposta
  IPC possa ser concluída.

## Rollback e estado desejado

Foram preservados os mecanismos já introduzidos nas fases anteriores:

- Firewall: rollback SQLite + reaplicação do estado anterior, last-known-good e
  Safe Mode como último recurso;
- NAT: rollback do estado persistido e reaplicação;
- Config geral: rollback de persistência/hostname/timezone/mode;
- Suricata: rollback de NFQUEUE/configuração/ruleset;
- DNS/blocklists: transação RPZ e restauração dos sets IP;
- restore de banco: staging validado e cópia de rollback.

## Systemd / privilégio root — decisão deliberada

O Manager continua fortemente isolado (`User=secentral`, `ProtectSystem=strict`,
`PrivateDevices`, `ProtectKernel*`, capabilities vazias). O Net-Daemon continua
root com `ProtectSystem=full`, `PrivateTmp`, `ProtectHome` e
`NoNewPrivileges`.

Não foram ativados nesta fase, sem teste de VM, hardenings adicionais como
`PrivateDevices`, `ProtectKernelModules`, `ProtectControlGroups`, filtros de
syscall mais agressivos ou restrições de namespace no Net-Daemon. Esse processo
precisa deliberadamente controlar nftables/Netlink/conntrack, carregar suporte
do kernel, gerenciar systemd, APT, Unbound, Suricata, resolver e sysctls. Aplicar
essas diretivas por tentativa e erro poderia criar falhas difíceis de recuperar.
Elas ficam como endurecimento futuro, uma por vez, acompanhado por teste Host e
Gateway.

## Gates adicionados

`scripts/check-ipc-integrity.py` verifica de forma estática:

- peer credentials e modo do socket;
- limites/request-response e JSON estrito;
- half-close e framing de um documento;
- propagação de deadlines/cancelamento e margens daemon < Manager nas mutações críticas;
- auditoria sem payload;
- allowlist de serviços e ausência de shell no controlador systemd;
- baseline de hardening dos dois units.

O gate foi integrado a `make check-contracts`.

## Validação neste ambiente

Passaram:

- `make format-check`;
- `make check-contracts`;
- `make docs-check`;
- `make frontend-assets-check`;
- parser ES-module de todos os 21 chunks embarcados;
- asset graph do frontend.

A suíte Go não pode ser executada neste runner porque os módulos Go necessários
não estão no cache e a rede externa está indisponível. O instalador no Debian 13
já demonstrou Go 1.26.5 e continua sendo o gate final de `go test ./...` antes da
instalação efetiva.

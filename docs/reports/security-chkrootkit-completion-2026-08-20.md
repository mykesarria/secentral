# Segurança — conclusão do módulo chkrootkit (2026-08-20)

Esta entrega fecha **Segurança > chkrootkit** como produtor independente da Central de Segurança. A visão geral agregada não é o alvo desta etapa.

## Contrato operacional

- `GET /api/security/chkrootkit/overview` — runtime, disponibilidade e ciclo `idle/running/completed/failed`.
- `GET /api/security/chkrootkit/history?limit=N` — até 100 tentativas persistidas.
- `GET /api/security/chkrootkit/runs/{id}` — resumo e achados normalizados da tentativa.
- `POST /api/security/chkrootkit/scan` — Operador/Admin; cria a tentativa e responde `202 Accepted` antes da execução privilegiada terminar.

O Manager grava a linha `running` antes de chamar o Net-Daemon. O job continua no servidor se o navegador sair da página. O frontend acompanha o recurso de execução por polling e atualiza Resumo/Detecções/Histórico quando ele vira `completed` ou `failed`.

## Fronteira privilegiada

O Net-Daemon usa exclusivamente `/usr/sbin/chkrootkit`, `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `-n`, diretório temporário root-only, timeout e saída limitada. Algumas revisões empacotadas na família Debian/Ubuntu avaliam `-n` antes de inicializar internamente `egrep` e `find`, produzindo `Invalid fstype: nfs`. O SECENTRAL resolve `grep` e `find` no próprio PATH confiável e os fornece somente como variáveis de bootstrap (`egrep=<grep> -E`, `find=<find>`), mantendo `-n` obrigatório. Se a incompatibilidade persistir, a execução falha fechada como `runtime_compatibility`; não existe retry sem `-n`. O runtime `/usr/lib/chkrootkit` e seus helpers precisam ser root-owned e não graváveis por grupo/outros; symlinks são rejeitados. O pré-flight também exige o superset histórico de comandos externos usado pelas revisões suportadas. `chkrootkit.timer` e `chkrootkit.service` precisam permanecer mascarados, o serviço inativo e `RUN_DAILY=false`.

A saída bruta não cruza IPC e não é persistida. Falhas são convertidas em códigos estáveis como `timeout`, `runtime_integrity`, `runtime_dependency`, `runtime_compatibility`, `external_schedule_active`, `output_limit`, `parse_failed`, `scanner_exit` e `scan_failed`. Saída vazia deixou de compartilhar a classificação de limite de saída: `output_limit` é reservado a overflow real; encerramento não zero antes de relatório válido vira `scanner_exit`, salvo quando o stderr corresponde ao padrão sanitizado de dependência ausente. Caminhos e texto bruto do processo ficam restritos aos logs do backend.

O instalador usa `apt-get --no-install-recommends`; por isso `binutils`, `procps`, `iproute2` e `net-tools` são instalados explicitamente com chkrootkit e o superset histórico de comandos exigidos pelo script é verificado depois da transação APT. Um probe funcional executa a revisão realmente instalada com o mesmo ambiente restrito do Net-Daemon, pré-resolve `grep/find`, semeia essas duas variáveis de bootstrap e mantém `-n`. Se ainda houver `Invalid fstype: nfs`, a instalação é recusada em vez de remover a exclusão de NFS.

## Persistência

`chkrootkit_scan_runs` agora persiste também `error_code` e `error_message`. A migração é aditiva para bases existentes. O histórico mantém até 100 tentativas terminais e não poda um job `running`. Ao iniciar o Manager, tentativas deixadas `running` por uma reinicialização anterior são encerradas como `failed / manager_restarted`.

`chkrootkit_findings` continua armazenando somente observações normalizadas e é removida em cascata com a execução.

## Semântica

`INFECTED` não significa comprometimento confirmado. O parser diferencia sinais (`INFECTED`, `WARNING`, `PACKET SNIFFER`, `Vulnerable but disabled`, suspeitos), verificações incompletas (`not tested` e determinados `not found`) e resultados sem indícios. Resultados informativos continuam contabilizados no total sem serem promovidos a ameaça.

## Interface

A subguia possui Resumo, Detecções e Histórico, estado de permissão, disponibilidade/versão, runtime e isolamento, job em andamento, erro sanitizado, contagens, duração, tamanho processado e escopo Host/Gateway. Em Gateway o scanner continua limitado ao appliance SECENTRAL.

O asset implantado pelo Manager inclui um chunk próprio `ChkrootkitView.js`; isso evita depender do antigo bloco chkrootkit embutido em `SecurityView.js`. O CSS de Segurança embarcado foi sincronizado com o fonte e o cache-bust da Central foi alterado para esta entrega.

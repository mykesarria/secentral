# SECENTRAL — Fase 4: Firewall + nftables + NAT

Data: 2026-08-07  
Base de trabalho: Fase 3.1 (`secentral-dev-0-1-0-ids-ips-catalog-phase3-1.tar.xz`)  
Escopo: integridade da cadeia Firewall/NAT, persistência versus runtime, rollback/safe mode, IPv4/IPv6, blocklists, integração Suricata/NFQUEUE e correção visual das subguias IDS/IPS.

## Resumo executivo

A Fase 4 não faz rollback geral do SECENTRAL. Ela preserva Conexões, DNS/dnstap, Suricata e IPC das fases anteriores e corrige a cadeia operacional:

`SQLite -> Manager -> IPC -> Net-Daemon -> nftables -> status da UI`.

Os principais problemas encontrados foram:

1. o painel considerava o firewall sincronizado comparando apenas quantidades de regras;
2. alterações HTTP podiam permanecer salvas no SQLite mesmo quando o daemon/kernel rejeitava a aplicação;
3. o Safe Mode apagava a tabela `inet secentral` inteira, removendo também NAT e sets de blocklist;
4. Port Forward criava DNAT, mas não criava a permissão correspondente no chain `forward`, cuja policy normal é DROP;
5. NAT podia ser configurado em Host e aceitava estados ambíguos/inválidos;
6. regras anti-lockout antigas podiam não estar protegidas se a migração não tivesse `system_match` consistente;
7. a barra de subguias IDS/IPS podia encolher verticalmente e ficar cortada quando warnings/alertas aumentavam o conteúdo.

## 1. Regras exibidas versus regras aplicadas

Foi adicionada assinatura SHA-256 determinística do desired state.

O Manager calcula a assinatura do conjunto ordenado persistido em SQLite. O Net-Daemon calcula a assinatura do payload tipado que realmente aceitou e só registra essa assinatura após:

- compilação do desired state;
- `nftables` aceitar o batch Netlink;
- health-check de conectividade passar.

`GET /api/firewall/status` agora expõe:

- `desired_signature`;
- `applied_signature`;
- `synchronized`;
- `last_applied_at`.

A UI deixou de considerar dois estados iguais simplesmente porque possuem a mesma contagem de regras.

Observação: esta assinatura prova o último commit aceito pelo SECENTRAL. Alterações manuais posteriores feitas diretamente com `nft` fora do SECENTRAL ainda não recebem um digest semântico equivalente nesta fase.

## 2. Persistência transacional

Create/Update/Enable/Delete do firewall e Create/Toggle/Delete do NAT agora são serializados e tratados como uma única operação visível ao operador:

1. grava alteração no SQLite;
2. envia o desired state completo ao Net-Daemon;
3. se o kernel/daemon rejeitar, restaura o registro anterior no banco;
4. reaplica o desired state anterior com timeout independente do request HTTP;
5. retorna erro ao frontend.

Assim, uma regra não pode ficar visualmente “habilitada” no banco enquanto o kernel mantém silenciosamente outro estado.

## 3. Rollback e Safe Mode

O Net-Daemon passa a manter em memória o último payload de firewall que passou no canário de conectividade.

Quando uma nova política corta todos os alvos que eram comprovadamente alcançáveis antes da alteração:

1. o daemon tenta restaurar a última política boa;
2. só se a restauração não recuperar conectividade entra em Safe Mode.

O Safe Mode foi corrigido para **não apagar a tabela `inet secentral` inteira**. Agora ele:

- coloca input/output/forward em ACCEPT;
- esvazia os chains IPS/NFQUEUE;
- preserva chains NAT;
- preserva os sets `blocklist_ipv4` e `blocklist_ipv6` e seus elementos.

Portanto, a recuperação de firewall não destrói o estado independente de NAT/blocklist.

## 4. Anti-lockout

`def-ssh` e `def-web` são tratados como regras imutáveis mesmo em bancos antigos onde `system_match` estivesse ausente.

Elas são instaladas antes dos lookups das blocklists IP e continuam sendo bypass explícito da fila IPS. O objetivo é impedir que um feed externo remova simultaneamente SSH e painel web, sem transformar tráfego comum em bypass do IDS/IPS.

## 5. Host versus Gateway

### Host

- regras customizadas habilitadas no chain `forward` são rejeitadas pelo daemon;
- a guia Encaminhamento fica desabilitada no frontend;
- Port Forward/NAT não pode ser criado/habilitado;
- regras NAT legadas desabilitadas continuam listáveis/removíveis;
- IPv4/IPv6 de input/output permanecem disponíveis.

### Gateway

- forward chain permanece com policy DROP;
- LAN -> WAN fallback continua depois das regras explícitas;
- NAT e Port Forward são aplicados somente no modo Gateway.

## 6. Correção funcional de Port Forward

Antes da Fase 4, `ApplyNAT` criava o DNAT em prerouting, porém o chain `forward` do firewall tinha policy DROP e não recebia uma regra de ACCEPT correspondente. Assim, um Port Forward podia parecer configurado e ainda não encaminhar tráfego novo.

Foi criado o chain regular `nat_forward`, controlado por `ApplyNAT`.

Para cada Port Forward habilitado, o SECENTRAL cria em um único batch:

- match da interface WAN/protocolo/porta externa;
- DNAT para IPv4/porta interna;
- match pós-DNAT da interface WAN, interface LAN, IP interno, protocolo e porta interna;
- ACCEPT no helper `nat_forward`.

O chain `forward` salta para `nat_forward` **depois das regras explícitas do usuário**. Assim, um DROP explícito continua podendo negar um Port Forward.

O masquerade WAN também é reconstruído junto com o estado NAT.

## 7. Validação NAT

NAT continua intencionalmente IPv4-only nesta versão.

Antes de qualquer mutação Netlink, o daemon valida todo o desired state NAT:

- NAT habilitado é recusado em Host;
- interface precisa ser exatamente a WAN configurada no Gateway;
- destino interno precisa ser IPv4 válido;
- protocolo precisa ser TCP ou UDP;
- porta WAN e porta LAN precisam ser uma porta única entre 1 e 65535;
- duas regras habilitadas não podem expor o mesmo `WAN + protocolo + porta externa`.

A validação HTTP também passou a exigir porta única para Port Forward.

## 8. NAT exibido versus aplicado

`GET /api/nat/rules` mantém o contrato de regras e acrescenta `runtime`:

- mode;
- `ipv4_only`;
- enabled_rules;
- applied_rules;
- desired_signature;
- applied_signature;
- synchronized;
- last_applied_at;
- warning.

A tela mostra aviso quando NAT está indisponível em Host ou quando desired/applied divergem.

## 9. IPv4 e IPv6

A Fase 4 preserva o compilador dual-stack de regras do firewall e os sets independentes:

- `blocklist_ipv4`;
- `blocklist_ipv6`.

As regras de bloqueio são instaladas em input/output e, no Gateway, forward. NAT/Port Forward permanece IPv4-only; não foi introduzido NAT66/NPTv6 implicitamente.

## 10. Blocklists

A atualização de listas IP continua serializada pelo mesmo mutex de escrita do Net-Daemon e troca os elementos dos sets por batch.

O Safe Mode não remove os sets nem seus elementos. Em modo normal, o firewall volta a referenciar os mesmos sets na próxima aplicação.

## 11. Suricata / NFQUEUE

Foi mantido o desenho da Fase 3:

- chains `ips_input`, `ips_output` e `ips_forward` separados;
- priority posterior ao filtro normal;
- somente tráfego aceito chega ao IPS;
- `QueueFlagBypass` evita outage caso o processo userspace desapareça;
- SSH e painel têm bypass específico;
- Gateway inspeciona forward;
- Safe Mode esvazia os chains IPS.

A alteração de uma regra do firewall enquanto IPS está habilitado preserva o estado `suricataEnabled` no mesmo FirewallManager e recompila os chains NFQUEUE junto com a política.

## 12. Correção visual IDS/IPS

`.ids-tabs` e seus botões passaram a usar `flex: 0 0 auto`. A barra tem altura mínima, `box-sizing: border-box`, overflow horizontal local e overflow vertical oculto.

Isso impede warnings de feeds/alertas de comprimirem a barra até esconder/cortar os botões das subguias.

A correção foi aplicada tanto no Vue/CSS fonte quanto no CSS embarcado que o Manager realmente serve.

## 13. Assets embarcados

Como o ambiente de construção disponível não possui `webui/node_modules`, as mudanças funcionais foram sincronizadas também com os assets embarcados e receberam cache-bust:

- `index-phase4-a329f83146c4.js`;
- `FirewallView-phase4-996e09440e39.js`;
- `NatView-phase4-9fdbbce5afca.js`;
- `NatView-phase4-a34ff1df9aff.css`;
- `IdsIpsView-phase4-816765602c74.css`.

O grafo de imports foi validado e os chunks JS alterados passaram em `node --check`.

## 14. Novos contratos de regressão

Foi adicionado `scripts/check-firewall-integrity.py`, integrado a `make check-contracts`.

Ele falha se forem removidos, entre outros:

- signatures desired/applied;
- rollback banco/runtime;
- preservação de tabela no Safe Mode;
- rejeição NAT em Host;
- binding à WAN;
- chain `nat_forward`;
- match pós-DNAT;
- validação de porta única;
- sets IPv4/IPv6;
- anti-lockout;
- NFQUEUE fail-open;
- guards Host no frontend fonte e embarcado;
- proteção contra recorte das subguias IDS/IPS.

O contrato cumulativo de preservação passou a ser `docs/reference/contracts/phase4-approved.json`.

## 15. Validação executada neste ambiente

Passaram:

- `make format-check`;
- `make check-contracts`;
- `make docs-check`;
- 88 rotas backend / 83 APIs;
- 71 chamadas frontend casadas com backend;
- 19 rotas Settings/RBAC;
- 35 ações IPC;
- Settings integrity;
- Connections integrity;
- IDS integrity;
- Firewall/NAT integrity da Fase 4;
- R11 preservation + mudanças aprovadas até Fase 4;
- source layout;
- inventário de arquitetura;
- frontend functional contracts: 13/13;
- Connections identity fonte + compilado;
- frontend asset graph;
- async page chunking;
- local-only runtime;
- legacy parity;
- `node --check` dos chunks alterados;
- `bash -n` do instalador e scripts de pacote;
- `go test ./internal/model ./internal/validate` em cópia isolada com diretiva Go reduzida apenas para compatibilidade do runner local.

## 16. Limitações da validação local

O runner atual possui Go 1.23.2 enquanto o projeto exige Go 1.25+. O cache local também não contém as dependências externas necessárias a `internal/netlink`, portanto a suíte Go completa não pode ser compilada aqui sem rede. A VM do usuário já demonstrou Go 1.26.0 e o instalador executa `go test ./...`; esse será o gate definitivo para os novos testes Netlink.

`webui/node_modules` não está presente e não há instalação externa disponível, então `vue-tsc`/Vite build limpo não foi executado. Por isso houve validação explícita dos assets embarcados.

`check-theme-system.mjs` continua acusando uma expectativa preexistente da tela Conexões (`btn btn-primary`). Essa verificação pertence à fase posterior de restauração do tema e não foi “corrigida” por oportunidade nesta fase.

## 17. Testes recomendados na VM

### Host atual

1. instalar a Fase 4 e confirmar que `go test ./...` passa no instalador;
2. criar/editar/desabilitar/excluir uma regra simples e verificar aplicação imediata;
3. confirmar `synchronized=true` em `/api/firewall/status` após commit;
4. confirmar que Encaminhamento fica indisponível em Host;
5. confirmar que NAT/Port Forward não pode ser habilitado em Host;
6. atualizar uma blocklist IP e confirmar que IPv4/IPv6 continuam operacionais;
7. iniciar Suricata em IPS e confirmar alertas/capture sem interrupção de Conexões;
8. provocar warnings na tela IDS/IPS e verificar que as subguias continuam totalmente visíveis.

### Gateway de laboratório com duas NICs

Esta parte precisa de teste real em uma VM Gateway, porque não pode ser validada honestamente em uma VM Host:

1. confirmar forwarding IPv4 e IPv6 entre LAN/WAN conforme políticas;
2. confirmar masquerade IPv4 LAN -> WAN;
3. criar Port Forward TCP e UDP e testar de um cliente no lado WAN;
4. confirmar que regra DROP explícita no forward pode negar o mesmo Port Forward;
5. tentar duplicar `WAN + protocolo + porta` e confirmar rejeição/rollback;
6. tentar usar a interface LAN como interface do Port Forward e confirmar rejeição;
7. reiniciar Manager/Net-Daemon/VM e confirmar persistência e assinaturas sincronizadas;
8. iniciar/parar Suricata IPS e verificar que tráfego forward é enfileirado sem quebrar NAT;
9. testar blocklists IPv4/IPv6 no forward;
10. validar acesso administrativo e comportamento de recuperação com console da VM disponível.

## Conclusão

A Fase 4 transforma Firewall e NAT em desired state transacional e verificável pelo SECENTRAL, corrige o caminho funcional de Port Forward no Gateway e preserva as proteções das fases anteriores. A validação definitiva de NAT/forward permanece dependente de uma topologia Gateway real com WAN/LAN distintas.

# SECENTRAL — revisão de integridade operacional e desempenho

Data: 2026-08-12

## Escopo

Revisão transversal do painel de Auditoria, Dashboard, Firewall/NAT, Conexões, DNS, IDS/IPS, persistência SQLite, telemetria Manager ↔ Net-Daemon e parâmetros de rede do Linux. O objetivo foi corrigir dados potencialmente enganosos, divergência entre estado persistido e runtime, caminhos silenciosos de erro e trabalho periódico evitável, preservando os contratos operacionais já existentes.

## Correções aplicadas

### Auditoria

- O contêiner principal e a grade de métricas agora podem encolher corretamente dentro do layout flex, evitando cards cortados em larguras intermediárias.
- A grade passa de 5 → 3 → 2 → 1 colunas conforme a largura disponível.
- Os cards deixam explícito que os números são do conjunto carregado/visível. A API combina fontes limitadas de painel, journal e serviços; rotular esses números como totais globais seria incorreto.
- A verificação SHA-256 da cadeia de auditoria recebeu cache curto de 30 s para evitar varrer toda a tabela em cada atualização da tela. Novos eventos atualizam a contagem em cache, mas não prolongam indefinidamente a janela de verificação.
- A retenção automática agora remove também eventos antigos da trilha de auditoria.

### Dashboard e telemetria

- Coletas concorrentes de métricas foram serializadas para impedir corrupção das bases usadas nos deltas.
- Deltas de rede e disco são monotônicos: reset de contador, troca de NIC ou reboot deixam o delta do ciclo em zero em vez de produzir underflow `uint64` e picos impossíveis.
- CPU passou a usar amostras consecutivas de `/proc/stat`; a coleta não dorme mais 100 ms dentro de cada requisição.
- Consultas `systemctl`/processos são cacheadas por 5 s, reduzindo subprocessos durante o SSE de 2 s.
- Interfaces recebem papel semântico (`wan`, `lan`, `host`, `unassigned`, `loopback`) no Net-Daemon. Dashboard e histórico usam o papel real em vez de inferir pela ordem/nome da NIC.
- Velocidade de link é lida de `/sys/class/net/<iface>/speed`; velocidade desconhecida aparece como indisponível, não como 1 Gb/s inventado.
- I/O de disco contabiliza apenas dispositivos inteiros; partições NVMe/MMC e `sd*`/`vd*`/`xvd*` não são somadas novamente.

### Firewall/NAT

- Mantido o controlador canônico já existente: escrita serializada, assinatura do estado desejado/runtime, canário de conectividade e rollback.
- Busca de regra por ID passou a consultar diretamente a chave primária em vez de carregar/percorrer a lista completa.
- Falha ao aplicar a política de acesso administrativo usa o rollback canônico e reporta também falha de rollback, em vez de ignorar erros secundários.

### Conexões

- Consultas por período deixaram de envolver a coluna temporal em `datetime(...)`, permitindo uso dos índices de timestamp existentes.
- Foi criado índice dedicado para `connection_logs.ts`, utilizado pela retenção.
- JSON inválido de aliases DNS persistidos passa a ser erro explícito; não é mais descartado silenciosamente.
- Se regras do firewall ou overrides DNS não puderem ser carregados, a API deixa de classificar conexões como `allowed` por padrão. A correlação falha explicitamente para não apresentar segurança não comprovada.

### DNS

- Alteração de upstream é validada/aplicada no Unbound antes do commit do estado desejado. Falha de persistência tenta restaurar o runtime anterior.
- Inclusão/remoção manual de override aplica imediatamente a política agregada; falha de runtime restaura o registro anterior no SQLite.
- Duplicatas de override deixam de ser ignoradas por `INSERT OR IGNORE` e passam a produzir conflito visível.
- Erros ao ler overrides durante atualização de blocklists deixam de ser ignorados.
- Override persistido inválido faz a aplicação da política falhar, em vez de ser omitido silenciosamente pelo Net-Daemon.

### IDS/IPS

- `SaveConfig` agora carrega o estado anterior, aplica/valida o runtime e, se o commit da configuração ou do perfil falhar, tenta restaurar o runtime/configuração anterior.
- A leitura de alertas EVE já possuía cache incremental por inode/tamanho/mtime e cache para arquivos rotacionados/comprimidos; esse comportamento foi preservado por já evitar reler todo o histórico a cada atualização.

### Rede / estado desejado

- Campos JSON de estado desejado de interfaces, VLANs, bridges e DHCP agora usam decodificação estrita. Corrupção deixa de virar uma lista vazia que poderia levar a uma reconciliação destrutiva.
- Dados de inventário meramente observacionais continuam tolerantes, evitando transformar telemetria parcial em falha de configuração.

### SQLite / retenção

- O expurgo manual corrigiu a unidade das amostras do Dashboard: elas são armazenadas em milissegundos, e agora o cutoff também usa `UnixMilli()`.
- A ação de manutenção de banco agora executa `PRAGMA quick_check(1)` antes de checkpoint WAL, `ANALYZE` e `VACUUM`. Se o SQLite reportar corrupção, a compactação não prossegue nem a UI declara o banco como íntegro.
- A UI foi atualizada para descrever corretamente a verificação e o escopo do expurgo (Conexões, Auditoria e métricas).

### Linux / SO

A política persistida e o instalador passam a reforçar:

- `accept_redirects = 0` em IPv4/IPv6;
- `secure_redirects = 0` e `send_redirects = 0` em IPv4;
- `accept_source_route = 0` em IPv4/IPv6;
- `rp_filter = 1`, SYN cookies e hardening ICMP já existentes foram preservados.

IPv6 Router Advertisement não foi desativado globalmente, porque a WAN pode depender de autoconfiguração em implantações legítimas.

## Validação

Passaram os verificadores de contratos de backend, auditoria, Settings, Conexões, IDS/IPS, Firewall, IPC, recuperação/installer, autenticação, provisionamento de rede, runtime Phase 8, source layout, testes de entrada/TLS/systemd, grafo de assets e sintaxe dos módulos JavaScript incorporados. Foi adicionado `scripts/check-operational-integrity.py` e integrado a `make check-contracts`.

Os verificadores históricos `check-preserved-contracts.py` e `check-phases1-6-closure.py` continuam divergindo porque seus snapshots aprovados antecedem mudanças já aceitas no projeto (novo frontend, rotas/IPC, Connections e arquivos adicionados em fases posteriores). Eles não foram atualizados artificialmente nesta correção.

A suíte Go não pôde ser compilada neste ambiente: `go.mod` exige Go 1.25.0 e a ferramenta disponível é Go 1.23.2, sem acesso ao toolchain/dependências externas. `gofmt`, contratos estáticos e validação dos assets incorporados foram executados. `webui/node_modules` também não está presente, portanto o bundle Vue não pôde ser recompilado de forma convencional; os assets incorporados afetados receberam as correções equivalentes e passaram por verificação de sintaxe/grafo.

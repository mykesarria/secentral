# Central de Segurança

## Estado

**S7.3 — Central de Segurança concluída e aceita funcionalmente no Gate 1 em
2026-08-27: módulos operacionais, ciclos persistentes, auditoria administrativa
e identidade Fluent. Correções específicas seguem na Etapa 2 de polimento sem
ampliar o escopo funcional.**

Este documento usa a numeração canônica do plano incremental da Central de
Segurança. Uma entrega intermediária de desenvolvimento havia agrupado a visão
geral na antiga etiqueta S2; por isso as etiquetas seguintes ficaram uma fase
adiantadas. A sequência canônica preservada a partir desta entrega é:

- **S1:** criar `SecurityView` e mudar a navegação principal de Tetragon para Segurança;
- **S2:** manter o Tetragon atual dentro de `Segurança > Tetragon`, sem mudar seu backend;
- **S3:** criar `Segurança > Visão geral`, inicialmente com Tetragon + Suricata + Firewall + DNS;
- **S4:** integrar Lynis como scanner, parser, histórico e UI;
- **S5:** integrar chkrootkit como scanner, parser, histórico e UI;
- **S6:** criar Achados normalizados;
- **S7:** correlacionar fontes;
- **S8:** somente então avaliar automação/enforcement baseado em correlação.

O identificador técnico interno da página continua `tetragon` para não quebrar
contratos históricos do shell, mas a rota pública canônica é `#/security`.
O alias legado `#/tetragon` continua aceito e é normalizado para `#/security`.
As subguias **Visão geral**, **Achados**, **Correlações**, **Tetragon**, **Lynis**
e **chkrootkit** são estado local do componente e **não alteram o hash**, seguindo
o mesmo padrão da tela de Configurações. URLs legadas que ainda contenham
`?section=...` são lidas apenas na primeira montagem para compatibilidade e em
seguida normalizadas para `#/security`.

## S2 — Tetragon dentro de Segurança

A S2 preserva o backend existente do Tetragon e apenas o posiciona como módulo
interno da Central de Segurança. Permanecem os contratos:

- `/api/tetragon/overview`;
- `/api/tetragon/events`;
- `/api/tetragon/probe`;
- controle manual do serviço (`start`, `stop` e `restart`);
- leitura limitada e redigida do log local;
- ausência de gRPC direto no navegador.

## S3 — Visão geral consolidada

A S3 introduz a visão geral com as quatro fontes previstas no roteiro original:
**Tetragon + Suricata + Firewall + DNS**. As fases S4 e S5 acrescentam Lynis e
chkrootkit à mesma visão sem apagar a origem de cada sinal. No estado atual são
seis fontes:

| Camada | Fonte | Contrato | Escopo |
|---|---|---|---|
| runtime local | Tetragon | `/api/tetragon/overview` | processos/kernel do próprio Linux |
| postura/hardening | Lynis | `/api/security/lynis/overview` | appliance SECENTRAL local |
| indícios de rootkit | chkrootkit | `/api/security/chkrootkit/overview` | appliance SECENTRAL local |
| IDS/IPS | Suricata | `/api/ids/overview` | tráfego configurado no Host/Gateway |
| enforcement | nftables | `/api/firewall/status` | política aplicada pelo SECENTRAL |
| DNS | Unbound | `/api/dns/status` + `/api/dns/stats` | resolução e políticas DNS |

Não existe score global de segurança. Um warning do Lynis, um evento Tetragon,
um alerta Suricata e um sinal chkrootkit são evidências de categorias diferentes.

A visão geral não espera mais a fonte mais lenta para publicar todas as demais.
Cada cartão sai de **Consultando…** assim que sua própria requisição termina;
falhas ficam isoladas por fonte e a barra de resumo só contabiliza respostas já
confirmadas. A mesma tela também mostra os oito achados normalizados mais recentes
das últimas 24 horas, sem promover eventos Tetragon comuns a incidentes.

As áreas internas seguem a hierarquia final da Central: Tetragon usa **Status,
Eventos, Integridade, Políticas e Diagnóstico**; Lynis usa **Resumo, Achados,
Hardening, Relatório e Histórico**; chkrootkit usa **Resumo, Detecções e Histórico**.

## S4 — Lynis

O Lynis permanece um auditor **sob demanda**, executado pelo Net-Daemon. Somente
usuários com papel `operator` ou superior podem iniciar auditorias. O navegador
não recebe `lynis-report.dat`, stdout/stderr bruto, caminhos temporários ou
parâmetros arbitrários de execução.

O ciclo é assíncrono e durável, equivalente ao do chkrootkit:

1. o Manager valida runtime, integridade e ausência de agendamento concorrente;
2. uma execução `running` é persistida antes do trabalho privilegiado;
3. a API responde `202 Accepted`, e fechar a página não cancela a auditoria;
4. a Web UI acompanha o ID por polling sem manter a requisição POST aberta;
5. o resultado normalizado termina como `completed`, ou como `failed` com erro sanitizado;
6. uma execução interrompida por reinício do Manager é recuperada com `error_code=manager_restarted`.

Contratos HTTP da S4:

- `GET /api/security/lynis/overview`;
- `GET /api/security/lynis/history?limit=N`;
- `GET /api/security/lynis/runs/{id}`;
- `POST /api/security/lynis/audit`.

O pacote da distribuição é usado pelo instalador, `lynis.timer` permanece sob
controle do SECENTRAL e a execução usa binário, perfil, runtime, limites e
timeouts controlados. O status também confirma `lynis.service`, máscara do timer,
segurança do agendamento, prontidão e auditoria ativa. O histórico mantém até 100
execuções terminais sem podar jobs em andamento, e o parser falha fechado em dados
inválidos ou fora dos limites.

O relatório técnico completo é projetado como pares chave/valor normalizados e
ordenados, limitado a 2.000 campos de até 4 KiB. Essa projeção é persistida em
`lynis_report_entries`, acompanha o histórico e pode ser pesquisada na guia
**Relatório**. O arquivo `lynis-report.dat`, stdout, log e caminhos temporários
continuam privados do Net-Daemon. Caso os limites sejam atingidos, a execução
permanece explícita e informa a truncagem; não apresenta uma visão silenciosamente
incompleta como se fosse o conteúdo integral.

## Sistema visual da Central

A Central usa as superfícies, tipografia e estados da identidade Fluent do
SECENTRAL. A navegação principal separa panorama e módulos sem criar outra rota;
a visão geral organiza as seis fontes por **integridade do appliance** e
**proteção do tráfego**. Textos operacionais usam a escala legível do sistema,
cartões adotam superfícies Mica discretas e estados ativos não dependem de brilho
permanente. O layout continua responsivo e neutro aos três temas suportados.

## S5 — chkrootkit

O chkrootkit é um scanner **sob demanda**, não um daemon residente do SECENTRAL.
O fluxo é:

1. usuário autenticado com papel `operator` ou superior solicita a varredura;
2. Manager valida disponibilidade/agendamento e persiste imediatamente uma execução `running`;
3. a API responde `202 Accepted` com o ID durável da execução; fechar a página não cancela o job;
4. um worker do Manager envia a ação IPC tipada `run_chkrootkit_scan` ao Net-Daemon;
5. Net-Daemon valida binário, helpers, comandos externos obrigatórios no PATH restrito, configuração e estado systemd;
6. execução ocorre sem shell, com argumentos, PATH, diretório temporário e timeout fixos;
7. stdout é limitado e normalizado somente na fronteira privilegiada;
8. Manager conclui a execução como `completed` ou persiste `failed` com código/mensagem sanitizados;
9. a Web UI acompanha a execução por polling, mantém histórico persistente e nunca recebe saída bruta.

Contratos HTTP da S5:

- `GET /api/security/chkrootkit/overview`;
- `GET /api/security/chkrootkit/history?limit=N`;
- `GET /api/security/chkrootkit/runs/{id}`;
- `POST /api/security/chkrootkit/scan`.

A persistência mantém no máximo 100 execuções terminais e remove seus achados em cascata;
uma execução `running` nunca é podada. O estado exposto é explícito: `idle`, `running`,
`completed` ou `failed`. Se o Manager reiniciar no meio de um job, a tentativa pendente
é encerrada como `failed` com `error_code=manager_restarted`, evitando histórico preso
eternamente em execução.

O parser limita saída a 2 MiB, quantidade de achados e tamanho dos campos. Uma
varredura fora dos limites ou sem registros reconhecidos falha fechada. Erros internos,
stdout/stderr e caminhos privilegiados ficam nos logs do serviço; SQLite e navegador
recebem apenas `error_code` e `error_message` próprios do SECENTRAL.

### Semântica do chkrootkit

`INFECTED` é um **indício para investigação e não confirma comprometimento por
si só**. O parser também diferencia:

- `Searching for X... not found`: a busca não encontrou aquele indício;
- `Checking X... not found`: teste incompleto por ausência de recurso/comando;
- `not tested`: verificação incompleta;
- `WARNING`, `PACKET SNIFFER`, `Vulnerable but disabled` e demais mensagens
  suspeitas: sinais que exigem contexto humano.

O executor aceita somente o caminho controlado pela distribuição, rejeita
symlinks e permissões inseguras, usa ambiente fixo, diretório temporário
root-only e uma varredura por vez. A execução mantém `-n` para excluir NFS.
Algumas revisões Debian/Ubuntu avaliam `-n` antes de inicializar internamente
`egrep` e `find`; o SECENTRAL pré-resolve `grep` e `find` no PATH confiável e
semeia apenas essas variáveis de bootstrap (`egrep=<grep> -E` e `find=<find>`).
Nenhum fallback remove `-n`; se a assinatura `Invalid fstype: nfs` persistir, a
execução falha fechada como `runtime_compatibility`. A ação é recusada se `chkrootkit.timer` ou
`chkrootkit.service` não estiverem mascarados, se o serviço estiver ativo ou se
`RUN_DAILY` não estiver explicitamente desabilitado. O status de runtime também
expõe versão, disponibilidade, `ready`, conflito de agendamento, job em andamento e
uma mensagem operacional sanitizada quando o scanner não pode ser executado. Se
algum utilitário necessário ao script estiver ausente no PATH confiável, o runtime
fica indisponível com `issue_code=runtime_dependency` antes de iniciar o processo;
isso é distinto de integridade inválida, erro de parser e limite de saída.

A UI de `Segurança > chkrootkit` possui **Resumo**, **Detecções** e **Histórico** reais.
Resumo mostra runtime/isolamento e o resultado selecionado; Detecções separa sinais
normalizados de testes incompletos; Histórico permite abrir qualquer tentativa,
inclusive falhas. Resultados `INFECTED`, `WARNING`, `PACKET SNIFFER` e equivalentes
continuam apresentados como indicadores para revisão, nunca como diagnóstico automático.

## S6 — Achados normalizados

A S6 adiciona uma leitura transversal em `Segurança > Achados` e o contrato
`GET /api/security/findings`. A normalização preserva a origem e não tenta
transformar sinais diferentes em um único score ou diagnóstico.

Fontes incorporadas nesta fase:

- **Lynis** → classe `posture`, com warnings como `review_required` e sugestões como `advisory`;
- **chkrootkit** → classe `compromise_indicator`, mantendo `INFECTED` e demais sinais como evidência para revisão, não prova de comprometimento;
- **Suricata** → classe `network_alert`, normalizando alertas EVE recentes e preservando se o evento foi apenas detectado ou bloqueado.

Cada item expõe `source`, `class`, `severity`, `status`, `scope`, `source_ref`,
timestamp, título e contexto. Os achados locais de Lynis/chkrootkit são uma
view SQLite somente leitura (`security_findings`) sobre seus históricos já
persistidos; os alertas Suricata continuam com EVE como fonte de verdade e são
normalizados no Manager. A API aceita filtros de fonte, classe, prioridade,
estado, período e busca textual, com limites explícitos.

**S6 permanece sem correlação:** observações repetidas em scans diferentes não
são deduplicadas, não existe `incident_id`, não há agrupamento entre host/rede e
nenhuma ação de firewall/serviço é disparada pela lista. Isso fica reservado à
S7 e eventual enforcement somente à S8.

### Correção Suricata entregue junto da S6

A correção é um bugfix de base e não muda o escopo funcional da fase. O serviço
Suricata não deve receber `--unix-socket` no `ExecStart`: essa opção seleciona o
modo de captura `UNIX_SOCKET` e impede que o IDS opere em AF_PACKET mesmo quando
a seção `af-packet` está correta na YAML. O controle passa exclusivamente por:

- `run-dir: /run/suricata/`;
- `unix-command.enabled: yes`;
- `unix-command.filename: run/suricata/secentral-command.socket`.

O valor de `unix-command.filename` precisa ser **relativo**: no Suricata 7 ele é
resolvido a partir do `localstatedir` usado na compilação, e não de `run-dir`.
Nos pacotes Debian/Ubuntu (`--localstatedir=/var`), o valor acima vira
`/var/run/suricata/secentral-command.socket`, equivalente a
`/run/suricata/secentral-command.socket`.

O readiness continua consultando `uptime`, `capture-mode`, `ruleset-stats` e
`iface-list` pelo `suricatasc`, esperando `AF_PACKET` no IDS e `NFQ` no IPS sem
que o socket de controle altere o mecanismo de captura. O arquivo
`/etc/secentral/suricata.env` permanece como marcador do estado desejado para
rollback, mas o serviço **não depende mais de expansão de variável de ambiente**
para selecionar captura. O `ExecStart` contém diretamente `--af-packet` em IDS
ou `-q 0` em IPS. Assim um arquivo de ambiente ausente não faz o Suricata
encerrar imprimindo `USAGE`. O `ExecStart` também reforça `unix-command.enabled`
e o filename relativo via `--set`, sem usar `--unix-socket` e, portanto, sem
trocar o runmode de captura para `UNIX_SOCKET`.

## S7 — Correlação e fechamento funcional da Central

A S7 adiciona `GET /api/security/correlations` como uma projeção **somente leitura**.
Uma correlação só é emitida quando existem pelo menos duas evidências independentes
com entidade e janela temporal compatíveis; observações isoladas permanecem apenas
em **Achados**. O mecanismo não cria incidente persistente, score global ou ação
automática.

Na rede, o Suricata funciona como âncora e a relação com conntrack/conexões e
nftables exige IP remoto compatível. Quando os dois lados possuem porta, protocolo
ou IP do cliente, esses campos também precisam coincidir. Evidência Tetragon só é
anexada ao fluxo quando o processo é compatível na janela curta e, quando ambos
os lados possuem PID, o PID também coincide. Identidade DNS confirmada pode ser
exibida como entidade/evidência adicional.

No host, Lynis + chkrootkit podem formar `host_risk_context` quando os achados
aparecem em janela compatível. A confiança é deliberadamente menor e a interface
deixa explícito que coexistência de postura fraca e indício local **não prova
causalidade nem comprometimento**.

A tela Segurança foi consolidada no mesmo sistema visual das demais páginas do
SECENTRAL: `.tabs/.tab`, `stats-strip`, cards, actionbar, alerts e estados vazios.
Visão geral, Achados, Correlações, Tetragon, Lynis e chkrootkit usam a mesma
hierarquia. Ações de origem navegam para IDS/IPS, Firewall, DNS, Conexões ou para
a subguia correspondente sem criar controles cenográficos.

### Controles Tetragon que deixam de ser apenas visuais

- Host/Gateway lê e grava a configuração geral real do SECENTRAL, com confirmação
  e papel `admin`; a reconciliação continua no mesmo controlador de Configurações;
- `observe-sensitive-paths` e `observe-privilege-change` são TracingPolicies fixas
  e allowlisted, aplicadas pelo Net-Daemon; YAML arbitrário não cruza Web UI/IPC;
- alterações ativas reiniciam o Tetragon, aguardam estabilidade e fazem rollback
  do arquivo/estado anterior se o serviço falhar; drift de arquivo bloqueia escrita;
- diagnóstico e controle de serviço exigem `admin`; Lynis/chkrootkit exigem
  `operator` ou `admin` para iniciar scans; perfis somente leitura continuam
  podendo investigar resultados;
- diagnósticos e alterações de política do Tetragon, auditorias Lynis e varreduras
  chkrootkit registram o iniciador na mesma trilha administrativa encadeada das
  Configurações, além do histórico técnico próprio de cada scanner;
- controles de enforcement futuro não são exibidos como botões desabilitados.
  Enforcement baseado em correlação continua fora desta versão e só poderá entrar
  como função operacional explícita, testável e opt-in.

A S7 não expõe `POST /api/security/correlate` nem `POST /api/security/enforce`;
correlações são calculadas na leitura e nunca alteram nftables, DNS, Suricata,
Tetragon ou serviços.

## Instalação segura

Lynis e chkrootkit são opcionais e instalados por **pacote assinado da distribuição via APT**. O
SECENTRAL não usa `curl | bash`, clone Git ou script remoto para instalar
componentes privilegiados. Unidades automáticas dos scanners são neutralizadas
antes/durante a instalação e o estado final é validado de forma fail-closed.

Para chkrootkit, o instalador valida `/usr/sbin/chkrootkit`,
`/usr/lib/chkrootkit` e `/etc/chkrootkit/chkrootkit.conf`, força
`RUN_DAILY="false"`, mantém `chkrootkit.service` inativo/mascarado e mantém
`chkrootkit.timer` mascarado. Como a instalação usa `--no-install-recommends`,
o SECENTRAL instala explicitamente `binutils`, `procps`, `iproute2` e `net-tools`
junto do scanner e verifica o superset histórico de comandos exigidos pelo
chkrootkit no PATH confiável, cobrindo revisões Debian/Ubuntu que usam `ss` ou
`netstat`, `grep` ou `egrep`. Depois da instalação, um probe funcional usa o
mesmo ambiente restrito do Net-Daemon, injeta os caminhos confiáveis de
`grep/find` necessários ao bootstrap precoce e mantém `-n` obrigatório. Em falha parcial do APT, o rollback tenta parar e
desabilitar unidades parcialmente instaladas antes de remover máscaras
temporárias criadas pelo próprio instalador.

## Host e Gateway

### Host

Tetragon observa runtime; Lynis audita postura; chkrootkit procura indícios
locais. Suricata, nftables e Unbound representam as demais camadas locais.

### Gateway

Tetragon, Lynis e chkrootkit continuam limitados ao **appliance SECENTRAL**.
Eles não auditam clientes da LAN. Tráfego encaminhado continua sob Suricata,
nftables, Unbound e conntrack. A interface explicita esse limite.

## Política cumulativa

1. nunca instalar componente privilegiado por `curl | bash`;
2. preferir pacote/release oficial com integridade verificável;
3. componentes opcionais ausentes não podem derrubar Manager, Net-Daemon,
   nftables, Unbound ou Suricata;
4. aplicar privilégio mínimo e não expor saída privilegiada bruta ao browser;
5. preservar Host e Gateway e corrigir causa-raiz sem presumir exclusividade de modo;
6. validar unidades/drop-ins e comportamento de instalação/upgrade/remoção;
7. não habilitar daemon/agendamento novo apenas para facilitar a UI;
8. tratar achados de scanners como evidências contextualizadas, não diagnósticos infalíveis.

## Próxima fase

- **S8:** somente depois avaliar automação/enforcement baseada em correlação, com opt-in, rollback e limites explícitos.


### Compatibilidade de distribuição do chkrootkit

O módulo segue o contrato do SECENTRAL: **Ubuntu e derivados e Debian e derivados**. A compatibilidade é validada contra o pacote assinado presente no host e não contra um codename fixo. Diferenças de ordem de bootstrap são tratadas sem afrouxar o scanner: `grep` e `find` são resolvidos no PATH confiável antes da execução para viabilizar `-n`, que permanece obrigatório em todas as revisões suportadas.

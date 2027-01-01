# SECENTRAL - Fase 3: integridade IDS/IPS e fechamento da cadeia de Conexoes

Data: 2026-08-07

## Escopo

Esta fase parte do pacote Phase 2 e faz duas coisas deliberadamente acopladas:

1. fecha o erro de bloqueio DNS iniciado pela tela Conexoes;
2. audita e endurece a cadeia Suricata/IDS/IPS sem redesenhar a tela.

Nenhum relaxamento de TLS foi introduzido para contornar proxy/interceptacao SSL.

## Evidencia real recebida

O CSV posterior a Phase 2 possui 47 conexoes e 33 colunas. Entre elas:

- 25 registros possuem Domain e todos usam dnstap/high;
- 41 possuem RemoteHost;
- 19 preservam Domain e RemoteHost simultaneamente;
- 47 possuem LocalHost;
- 12 fluxos usam porta remota TCP/853;
- os quatro destinos DoT observados incluem Cloudflare e Quad9;
- fluxos DoT ativos foram atribuidos ao processo unbound com PID/UID/usuario.

Isso confirma que a cadeia DNS que alimenta Conexoes esta operacional e fornece uma sonda
real para verificar se Suricata esta capturando trafego.

## Correcao: bloquear dominio pela tela Conexoes

Causa: o Manager serializava DNSOverride inteiro para IPC. Esse objeto inclui metadados de
banco (id, created_at, created_by), mas o contrato privilegiado do Net-Daemon aceita apenas
{domain,type} e rejeita campos desconhecidos.

Correcao:

- criada conversao explicita para DNSOverrideIPCEntry;
- mantido DisallowUnknownFields no Net-Daemon;
- quick-block DNS usa /api/blocklists/update?cache_only=1;
- reapply local usa caches last-known-good e nao depende de Internet;
- update explicito de listas continua tentando atualizar as fontes remotas normalmente.

## Diagnostico Suricata

A evidencia da instalacao mostrou que o download do indice e do ET Open falhou por validacao
TLS externa. O suricata-update caiu para conteudo empacotado/distribuicao e carregou um
ruleset pequeno. O instalador antigo, entretanto, imprimia mensagem de sucesso afirmando que
ET Open havia sido baixado.

Um processo Suricata active, sozinho, nao prova que o IDS esteja vendo pacotes nem que as
fontes externas estejam saudaveis. A fase passa a separar esses estados.

## Mudancas IDS/IPS

### Prova de captura

O runtime le o evento EVE stats mais recente e expõe:

- decoder_packets;
- kernel_packets;
- kernel_drops;
- engine_alerts;
- timestamp e freshness.

O Overview produz warning quando o servico esta ativo mas:

- nao existe stats EVE;
- stats pararam de avancar;
- nenhum pacote foi observado;
- perda de captura excede 1 por cento depois de amostra relevante.

### Canary local DoT

local.rules possui uma regra gerenciada informativa na porta TCP/853, SID 9900001, limitada a
um alerta por destino a cada 300 segundos. Ela nao classifica DoT como ameaca; serve apenas
como prova operacional de que a interface IDS consegue observar o caminho usado pelo Unbound.

A deteccao TLS tambem passa a incluir 443 e 853.

### Confianca das fontes de regras

- falhas/fallback do suricata-update sao detectados e exibidos como estado degradado;
- uma atualizacao degradada que derrube um ruleset LKG >= 1000 regras para menos da metade e
  rejeitada antes da ativacao;
- local.rules, suricata.rules e arquivos auxiliares participam do staging/rollback atomico;
- o instalador diferencia ET Open realmente atualizado de fallback local/distribuicao;
- nenhum --no-check-certificate ou equivalente foi adicionado.

## Validacoes executadas neste ambiente

Passaram:

- make check-contracts;
- 88 rotas backend / 83 API;
- 35 acoes IPC;
- Settings integrity;
- Connections integrity;
- IDS integrity;
- preserved-contracts;
- source-layout;
- architecture inventory;
- frontend functional contracts 13/13;
- Connections source + compiled identity contract;
- asset graph;
- node --check nos chunks Phase 3;
- bash -n installer/install.sh;
- gofmt em cmd/ e internal/ modificados.

Limitacoes locais:

- Go local e 1.23.2, enquanto o projeto exige >=1.25; os testes Go completos devem rodar no
  instalador da VM com Go 1.26.0;
- npm ci offline nao possui vue-tsc no cache; por isso nao houve rebuild Vite limpo;
- o chunk de Conexoes foi sincronizado/cach-busted manualmente e validado pelo asset graph;
- check-connections-identity-source.mjs requer loader TypeScript/node_modules e nao roda neste
  ambiente, mas check-connections-identity.mjs valida fonte e contrato compilado sem essa
  dependencia.

## Checklist de teste na VM

1. Instalar o pacote e confirmar a suite Go do instalador.
2. Abrir Conexoes e bloquear um dominio: o segundo POST deve ser
   /api/blocklists/update?cache_only=1 e nao deve haver unknown field id.
3. Iniciar Unbound e Suricata; se necessario reiniciar Unbound uma vez para criar novos fluxos
   TCP/853 depois do inicio do Suricata.
4. Aguardar 10-30 s e consultar /api/ids/overview. capture deve estar available/fresh e os
   contadores de pacotes devem ser >0 em uma interface ativa.
5. Verificar Alertas: deve surgir SECENTRAL INFO DNS over TLS observado quando trafego :853 for
   capturado (rate-limited por destino).
6. Se capture avanca mas nao ha canary, validar local.rules e suricata -T.
7. Se capture nao avanca, investigar interface/AF_PACKET antes de culpar regras.
8. Se fontes aparecerem degradadas, corrigir a cadeia de confianca/rede do proxy para recuperar
   ET Open; nao desabilitar verificacao TLS.

## Observacao de desempenho

O console real ainda mostrou picos de /api/connections enquanto grandes atualizacoes de
blocklists estavam em andamento. Phase 2 removeu a varredura /proc do caminho sincrono; os
novos picos coincidem com carga pesada de DNS/blocklist e devem ser tratados na fase propria
de DNS/blocklists se persistirem. O quick-block DNS desta fase deixa de disparar download
remoto e reduz um gatilho importante, mas esta fase nao reestrutura o coletor conntrack.

# Tela de Conexões

A tela de Conexões apresenta os fluxos observados pelo `nf_conntrack` e os
eventos de bloqueio emitidos pelo nftables. Fluxos recebem enriquecimento DNS,
política, tráfego e duração; eventos preservam a decisão real do firewall.

## Arquitetura

```text
                         processo sem privilégios
Unbound ── dnstap/UDS ──> secentral-manager ──> índice DNS com TTL
                                      │
                                      │ correlação por cliente + IP + horário
                                      ▼
nf_conntrack ──> secentral-netdaemon ── IPC ──> API / tela de Conexões
     /proc ─────> metadado experimental de processo ┘   (somente modo Host)
nftables ── NFLOG grupo 100 ──> agregador de eventos ────┘
```

O SECENTRAL continua com dois binários de produção:

- `secentral-netdaemon`: único processo privilegiado; lê conntrack e `/proc`, controla nftables e serviços;
- `secentral-manager`: processo sem privilégios; recebe dnstap, mantém o índice temporário e atende a API/UI.

O receptor dnstap fica em um pacote isolado (`internal/dnsobserver`). Caso o volume ou a arquitetura exijam separação futura, ele pode ser extraído sem alterar o formato do índice ou a API.

## Isolamento do socket dnstap

O socket padrão é:

```text
/run/secentral-dnstap/dnstap.sock
```

Ele usa modo `0660` e o grupo dedicado `secentral-dnstap`. Apenas os usuários dos serviços `secentral-manager` e `unbound` são incluídos nesse grupo.

O usuário do Unbound **não** é incluído no grupo `secentral`, pois esse grupo permite acesso ao IPC privilegiado do netdaemon. O usuário `secentral` também não precisa pertencer ao grupo privado do Unbound.

## Modos de proteção

### Host

Protege apenas o sistema operacional local.

- `outbound`: host local para rede remota;
- `inbound`: rede remota para host local;
- `local`: comunicação entre endereços locais;
- `unknown`: fluxo que não pôde ser associado a um endereço local.

Para TCP e UDP, o netdaemon ainda cruza experimentalmente a tupla normalizada
com `/proc/net/tcp*`, `/proc/net/udp*` e os descritores `socket:[inode]` em
`/proc/<pid>/fd`. Quando possível, a API preserva:

- PID;
- UID e nome do usuário;
- nome do processo.

A identificação é apenas uma fotografia e fica indisponível para muitos fluxos
curtos, processos encerrados, sockets compartilhados ou tráfego em outros
namespaces de rede. Por isso, processo e aplicação não são apresentados na
tabela, nos detalhes, na busca nem na exportação CSV desta versão. Os campos
permanecem compatíveis no backend para pesquisa e patches futuros.

Uma identificação confiável em tempo de abertura/fechamento do socket exigirá
uma fonte orientada a eventos, como diagnóstico de sockets combinado com
telemetria do kernel. Isso fica no roadmap e não bloqueia o polimento da tela.

### Gateway

Protege dispositivos atrás da LAN principal e de todas as interfaces lógicas
internas gerenciadas pelo SECENTRAL.

- `outbound`: rede interna para WAN;
- `inbound`: WAN para rede interna, incluindo DNAT/port forwarding;
- `lateral`: comunicação dentro de uma rede interna ou entre LANs/VLANs;
- `local-outbound` e `local-inbound`: tráfego do próprio firewall;
- `transit`: encaminhamento que não pôde ser associado a nenhuma rede interna
  gerenciada.

Os prefixos são lidos de todas as interfaces gerenciadas, não apenas da LAN
primária. Isso mantém a correlação DNS elegível em fluxos inter-VLAN mesmo
quando uma política explícita de firewall permite essa comunicação.

Nesse modo, o domínio só recebe confiança alta quando o evento dnstap pertence ao mesmo `client_ip` que originou o fluxo.

O indicador **DNS exato por endpoint** usa somente conexões de aplicação
elegíveis: saída/lateral no Gateway e saída local no modo Host. Consultas DNS
em portas 53/853 e registros NFLOG ficam fora do denominador, porque uma
consulta ao resolvedor não é uma conexão ao IP retornado por ela. A tela mostra
se o Anti-Bypass está apenas configurado ou realmente ativo no nftables e
separa consultas DNS clássicas dirigidas a resolvedores públicos de tentativas
DoT/DoQ.

Em Gateway, alta confiança não é descoberta por PTR. Ela depende da sequência
cliente LAN → Unbound/dnstap → resposta com IP → conexão do mesmo cliente ao IP
dentro do TTL. O hostname PTR permanece uma identidade remota de baixa
confiança e não é promovido a domínio consultado.

## Eventos do firewall

Regras `drop` e `reject`, blocklists IP, estados inválidos e as políticas
padrão de INPUT/FORWARD possuem uma regra paralela de observação. Essa regra:

- repete somente as condições da política;
- aplica limite de 25 eventos por segundo, com burst de 50;
- copia no máximo 128 bytes, suficientes para cabeçalhos IP e transporte;
- envia o cabeçalho ao grupo NFLOG 100;
- não contém veredito, portanto nunca substitui nem contorna o bloqueio real.

O `secentral-netdaemon` descarta imediatamente a cópia do pacote depois de
extrair família, endereços, protocolo, portas, flags TCP e tipo/código ICMP.
Conteúdo de aplicação não é armazenado. Eventos iguais são agregados em janelas
de dez segundos e preservam primeira/última ocorrência, contagem e bytes.

A identificação distingue:

- tentativa TCP SYN;
- pacote TCP comum;
- datagrama UDP;
- ping e demais mensagens ICMP/ICMPv6;
- estado conntrack inválido;
- bloqueio por lista de endereços IP;
- regra explícita `drop/reject`;
- política padrão da cadeia.

Uma tentativa isolada não é rotulada como port scan. Reconhecimento depende de
correlação entre vários eventos e permanece uma evolução futura, evitando
afirmações de segurança sem evidência suficiente.

Os eventos são armazenados separadamente em `firewall_events`, mas aparecem na
mesma tabela visual. O filtro **Origem dos dados** oferece Tudo, Conexões
(conntrack) e Eventos do firewall. Linhas NFLOG mostram o selo NFTABLES, ação,
regra, interfaces e ocorrências agregadas; não exibem estado ou duração como se
fossem conexões estabelecidas.

## Endpoints normalizados

Cada fluxo expõe:

- `client_ip` e `client_port`: endpoint protegido;
- `remote_ip` e `remote_port`: peer remoto;
- `service_port`: porta que representa o serviço acessado ou publicado;
- tuplas originais e de resposta do conntrack para auditoria de NAT.

## Comportamento da interface

### Implementação Vue nativa

Conexões é a primeira tela promovida para uma área definitiva do frontend:

```text
webui/src/features/connections/
├── ConnectionsView.vue       # marcação declarativa
├── useConnections.ts         # estado, filtros, polling e modais
├── useConnectionChart.ts     # gráfico ao vivo e histórico
├── connections.api.ts        # chamadas HTTP e linha temporal
├── connections.utils.ts      # normalização, formatação e regras rápidas
├── connections.css           # estilos com escopo do componente
└── types.ts                   # contratos TypeScript
```

Em `/app`, essa implementação é importada diretamente e o bloco clássico de
Conexões não entra no CSS nem no JavaScript legado. O HTML completo anterior
continua disponível em `/dashboard` como fallback de comparação.

O polling inicia somente quando a navegação adiciona `active` à raiz
`page-connections`, é encerrado ao trocar de tela e não cria temporizadores
duplicados. Filtros e tabela são computados pelo estado reativo, sem busca de
elementos por ID, HTML montado por strings ou handlers inline.

### Análise temporal e composição

A área analítica apresenta quatro cartões simultâneos e compactos:

| Cartão | Visualização | Dados |
| --- | --- | --- |
| Transporte | linhas | TCP, UDP, ICMP/ICMPv6 e outros protocolos |
| Direção | linhas | entrada, saída e outras direções |
| Serviços de rede | rosca | HTTPS/TLS, HTTP, DNS/DoT, SSH/SFTP, NTP, QUIC/HTTP3, ICMP e outros |
| Top Conexões | tabela | domínio correlacionado ou IP remoto, quantidade de conexões e tráfego |

Em telas largas os quatro cartões ficam na mesma linha. A grade passa para
duas colunas em larguras intermediárias e uma coluna em dispositivos menores,
sem alterar a ordem acima. Os cartões de linhas têm a mesma altura e a mesma
escala temporal, facilitando a comparação entre protocolo e direção sem
sobrepor seis séries em um único gráfico.

No modo ao vivo:

- o conntrack continua sendo consultado a cada 3 segundos;
- a renderização desloca a janela a cada 125 milissegundos;
- os valores entre duas consultas são interpolados com a mesma curva usada no
  Dashboard;
- um desfoque simétrico de sete pontos elimina degraus visuais;
- 480 pontos formam uma janela móvel de aproximadamente 60 segundos;
- as sete séries dos dois gráficos de linhas são suavizadas em conjunto;
- a rosca representa a fotografia atual dos serviços de rede;
- o ranking agrupa as conexões ativas por domínio e usa o IP remoto quando a
  correlação DNS não está disponível.

Essa animação não aumenta a frequência de chamadas à API nem ao netdaemon.

Nos períodos de 15 minutos a 7 dias e no intervalo personalizado, o frontend
consulta `GET /api/connections/timeline`. O SQLite agrupa o histórico completo
em 60 intervalos pelo horário de última observação do fluxo. Essa consulta não
usa o limite de apresentação de 10.000 linhas da tabela. O mesmo endpoint
calcula o Top 25 sobre todo o período filtrado; a tabela compacta mostra cinco
destinos por subpágina.

As quatro visualizações acompanham:

- busca livre;
- origem dos dados;
- protocolo;
- direção;
- estado TCP;
- endpoint protegido;
- porta de serviço;
- somente conexões com domínio;
- inclusão ou ocultação das conexões locais.

Ordenação e quantidade de linhas continuam sendo controles exclusivos da
tabela principal e, por isso, não alteram os gráficos nem o ranking. Durante
uma nova agregação, a série anterior pode permanecer visível, mas o estado muda
para **agregando** até que os novos pontos sejam recebidos.

Na legenda, os números ao vivo representam a fotografia atual. No histórico,
representam a soma de todos os intervalos do período. Os estados TCP continuam
disponíveis como um diagnóstico compacto acima dos cartões; no histórico, o
valor é o último estado observado antes de o fluxo desaparecer do conntrack,
não uma trilha completa de transições.

Serviços são estimados de forma determinística por transporte e
`service_port`: TCP 443/8443 é HTTPS/TLS, TCP 80/8080 é HTTP, TCP/UDP 53 e TCP
853 são DNS/DoT, TCP 22 é SSH/SFTP, UDP 123 é NTP, UDP 443 é QUIC/HTTP3 e
ICMP/ICMPv6 é ICMP. Todo fluxo não classificado permanece em **Outros**. Essa
heurística não afirma qual protocolo de aplicação existe dentro de uma porta
atípica; uma integração futura com `app_proto` do Suricata poderá refinar a
identificação sem alterar as categorias da interface.

### Interação com os gráficos

Os gráficos de Transporte e Direção usam seleção por proximidade no eixo
temporal: não é necessário posicionar o ponteiro exatamente sobre o traço. Ao
passar o mouse, o tooltip reúne os valores de todas as séries visíveis na mesma
amostra. A área de acerto dos pontos é ampliada sem desenhar marcadores
permanentes, preservando o aspecto compacto. Dentro do tooltip, cada série usa
um ponto circular de 7 px igual ao indicador da legenda.

Cada item das legendas é um botão. Nos gráficos de linha, um clique oculta
somente aquela curva. Em Serviços de rede, o mesmo gesto oculta somente a fatia
correspondente da rosca. Outro clique restaura a curva ou fatia. O item atenuado
e `aria-pressed` identificam uma série temporariamente escondida; a coleta, a
interpolação e os totais continuam funcionando normalmente. Esse estado também
é preservado quando os gráficos são reconstruídos ao alternar entre o modo ao
vivo e um período histórico.

A legenda de Serviços de rede reserva colunas independentes para indicador,
nome e valor. Todos os números ficam alinhados pela borda direita, mesmo quando
os rótulos ou as contagens têm comprimentos diferentes. O conjunto ocupa apenas
a largura necessária e o espaço restante fica com a rosca.

Top Conexões mantém cinco linhas compactas. Domínio, IP/serviço, quantidade e
tráfego possuem hierarquia tipográfica própria, truncamento com tooltip e
realce discreto de linha, melhorando a varredura sem aumentar o cartão.

### Disposição dos filtros

Em uma tela larga, os campos e o grupo de ações compartilham a mesma faixa
horizontal sempre que houver espaço. A grade pode quebrar de forma balanceada
em larguras intermediárias e passa explicitamente para duas colunas em telas
menores. **Mostrar conexões locais**, **Filtrar**, **Limpar** e **Exportar CSV**
permanecem agrupados, sem empurrar o botão de exportação para fora da página.

### Paginação da tabela

As opções de 50, 100, 250 e 500 definem o tamanho da página; elas não cortam
mais o resultado nesse número. A navegação exibe primeira página, anterior,
uma janela de páginas numeradas, próxima e última página. Uma mudança de
filtro, ordenação, período ou tamanho retorna à primeira página, enquanto uma
atualização do modo ao vivo apenas corrige a página atual se ela deixar de
existir.

A consulta histórica da tabela mantém o limite de apresentação de 10.000
registros por período para proteger a interface. Os gráficos e o Top Conexões
são agregados diretamente no SQLite e continuam considerando todo o período,
mesmo quando esse limite é atingido.

### Controles de filtro tematizados

Os sete seletores de Conexões — origem, protocolo, direção, estado TCP, período,
ordenação e limite — usam `UiSelect.vue`. A lista aberta é renderizada pelo
Vue com as cores do SECENTRAL e não depende mais do tema do navegador ou do
sistema operacional.

Os campos **De** e **Até** usam `UiDateTimePicker.vue`. O painel oferece:

- calendário com navegação mensal;
- hora, minuto e segundo;
- digitação no formato `dd/mm/aaaa hh:mm:ss`;
- ações explícitas de cancelar e aplicar;
- reposicionamento acima ou abaixo do campo conforme o espaço disponível.

Os valores internos permanecem no formato local
`YYYY-MM-DDTHH:mm:ss`, os IDs históricos foram preservados e nenhuma chamada de
API ou regra de filtragem foi alterada. Os painéis usam `Teleport` apenas para
não serem cortados pelas áreas com `overflow`; esta mudança não introduz a
camada de identidade visual global descartada anteriormente.

As listas aceitam mouse, Enter, Espaço, setas, Home, End, Escape e Tab. O
calendário mantém controles nativos de teclado por meio de botões semânticos.

### Conexões locais e infraestrutura da máquina

Tráfego estritamente local fica oculto por padrão para não dominar a tabela e
as estatísticas. Uma conexão é classificada como local para essa apresentação
quando:

- a direção normalizada é `local`;
- o domínio é `localhost` ou termina em `.localhost`;
- qualquer endpoint original, normalizado ou de resposta é loopback IPv4 ou
  IPv6.

Endereços privados de dispositivos da LAN não são ocultados apenas por serem
privados. Isso preserva a visibilidade dos clientes protegidos no modo Gateway.

O botão **Mostrar conexões locais** funciona como o filtro de infraestrutura
local: apresenta a quantidade escondida e alterna entre incluir e ocultar esses
fluxos. Selecionar explicitamente a direção `local` também ativa sua exibição.
O filtro afeta a tabela, os cartões de estatísticas e a exportação CSV.

O cartão de Transporte apresenta todos os fluxos **TCP**, **UDP**, **ICMP** e
**ICMPv6** do resultado atual, além de preservar **Outros** para qualquer
protocolo restante. Ele acompanha protocolo, direção, estado, período, busca e
demais filtros. Assim, `ESTABLISHED` continua disponível como filtro e
diagnóstico de estado, mas não é imposto silenciosamente ao contador TCP.

Eventos de bloqueio DNS não são convertidos em conexões artificiais. Eles
permanecem na tela DNS, que possui o contexto correto de consulta, cliente,
decisão RPZ e ação de permissão. A tela Conexões continua descrevendo fluxos
reais observados pelo conntrack.

### Bloqueio a partir de uma conexão

Ao abrir o bloqueio, a interface guarda uma fotografia da conexão selecionada.
Assim, uma atualização do polling não troca o destino enquanto o administrador
decide a política.

Durante a requisição:

- os botões de ação e fechamento ficam desabilitados;
- somente a opção selecionada exibe o estado `Aplicando...`;
- cliques duplicados são ignorados;
- o polling é pausado e reiniciado ao terminar;
- o modal fecha apenas depois da confirmação de sucesso;
- erros mantêm o modal aberto e são apresentados em um aviso.

Em hardware mais lento ou em Live ISO, a aplicação de nftables/RPZ pode levar
alguns segundos. O estado ocupado é uma confirmação visual de que a primeira
ação já foi recebida.

O bloqueio rápido por IP ou fluxo aceita endereços IPv4 e IPv6. A regra enviada
ao Firewall recebe `family=ipv4` ou `family=ipv6` conforme o endereço remoto;
um fluxo observado como ICMPv6 é compilado como o protocolo lógico `icmp` na
família IPv6. Assim, o botão não cria uma regra dual-stack mais ampla do que a
conexão selecionada.

### Exportação

**Exportar CSV** grava todas as conexões que correspondem aos filtros atuais,
sem limitar o arquivo à quantidade de linhas exibida na tabela.

## Correlação DNS por dnstap

O Unbound envia somente eventos `CLIENT_RESPONSE` ao socket local. O manager decodifica Frame Streams, protobuf dnstap e a mensagem DNS em wire format.

Para cada resposta, são extraídos:

- IP do cliente;
- domínio consultado;
- tipo da consulta;
- respostas A e AAAA;
- cadeia CNAME;
- código de resposta;
- bit RA e decisão de política RPZ;
- transporte;
- horário da resposta;
- menor TTL aplicável.

O índice principal é:

```text
(client_ip, answer_ip) -> observações DNS válidas pelo TTL
```

Ao enriquecer uma conexão, o sistema procura uma observação:

1. do mesmo cliente;
2. para o mesmo IP remoto;
3. anterior ao início observado da conexão, com tolerância curta para a janela de coleta;
4. ainda válida pelo TTL;
5. mais recente entre as candidatas.

Uma associação confirmada é preservada durante a vida daquele fluxo. O vencimento do TTL impede novas associações com o registro antigo, mas não apaga o domínio de uma conexão já correlacionada.

### Níveis de confiança

- `high` / `dnstap`: cliente, IP respondido e janela temporal correspondem;
- `medium` / `unbound-cache`: fallback pelo cache global do Unbound;
- `low` / `ptr`: reverse DNS;
- sem domínio: nenhuma associação aceitável foi encontrada.

O cache global continua disponível porque pode ajudar quando o dnstap é desabilitado, o Unbound não suporta a funcionalidade ou o observer iniciou depois da consulta.

Respostas negativas sem A/AAAA não entram no índice de correlação de conexões,
mas não são descartadas. Elas alimentam os contadores DNS e a janela de eventos
recentes. Com Unbound 1.15.0 ou superior, `rpz-signal-nxdomain-ra` permite
classificar exatamente o `NXDOMAIN` produzido pela RPZ sem confundi-lo com um
domínio inexistente no upstream.

## Campos principais da API

```json
{
  "mode": "gateway",
  "direction": "outbound",
  "client_ip": "192.168.1.20",
  "remote_ip": "203.0.113.50",
  "service_port": "443",
  "local_host": "secentral-gateway",
  "domain": "api.example.com",
  "dns_aliases": ["edge.example.net"],
  "dns_query_type": "A",
  "dns_source": "dnstap",
  "dns_confidence": "high"
}
```

Os campos opcionais `process_name`, `process_pid`, `process_uid` e
`process_user` podem existir no modo Host. `local_host` identifica o equipamento
protegido e é exibido abaixo do endpoint local. Nomes PTR sintéticos iniciados
por `_`, como `_gateway`, não são apresentados como identidade remota.

No modo Host, fluxos TCP cujo tuple do conntrack aparece invertido são
reclassificados como entrada quando a porta local pertence a um socket em
estado de escuta. Assim, uma sessão SSH com porta local 22 continua sendo
mostrada como **Entrada / SSH**, mesmo quando o kernel entrega primeiro o tuple
de resposta.

## DNS externo, DoT, DoH e VPN

A associação depende de o cliente utilizar o Unbound do SECENTRAL.

- DNS tradicional enviado a outro resolvedor pode ser bloqueado ou redirecionado por uma política opcional, mas não deve ser assumido automaticamente;
- DoT externo na porta 853 pode ser identificado por porta, porém não revela o domínio consultado;
- DoH usa HTTPS e pode se misturar ao tráfego web comum;
- VPNs encapsulam DNS e conexões, impedindo a correlação interna;
- aplicações podem conectar diretamente por IP ou reutilizar cache local antigo.

A interface deve mostrar “sem associação” nesses casos, em vez de inferir um domínio com falsa precisão.

## API

### Fluxos ativos

```http
GET /api/connections
```

A resposta contém modo, interfaces, fotografia do conntrack, estatísticas e estado da correlação dnstap/cache/PTR.

### Histórico

```http
GET /api/connections/history?minutes=15
```

Quando um fluxo desaparece do conntrack, o registro final preserva domínio,
aliases, origem/confiança DNS e qualquer metadado experimental de processo que
tenha sido capturado.

### Linha temporal agregada

```http
GET /api/connections/timeline?minutes=10080&buckets=60&protocol=tcp
```

O endpoint aceita os mesmos limites de período do histórico, com máximo de 90
dias, e entre 24 e 120 intervalos. A resposta preenche inclusive intervalos sem
ocorrências para que a linha temporal permaneça contínua e inclui
`top_connections` com até 25 destinos calculados sobre todo o período.

Filtros opcionais:

```text
protocol, direction, state, client, remote_port, search,
domain_only=1, include_local=1
```

## Validação

Validação padrão:

```bash
./scripts/verify.sh
```

Validação com Unbound real e dnstap:

```bash
./scripts/verify.sh --unbound
```

O segundo comando exige uma compilação do Unbound com `--enable-dnstap`.

Na VM, valide ainda:

- movimento contínuo durante pelo menos duas atualizações de 3 segundos;
- pausa e retomada sem temporizadores duplicados;
- dois gráficos de linhas atualizados simultaneamente e sem efeito de
  “tick-tack”;
- rosca de estados TCP e Top Conexões coerentes com os filtros;
- períodos de 15 minutos, 24 horas e 7 dias;
- gráficos, legendas e ranking reagindo a cada filtro;
- paginação da tabela com todos os tamanhos e navegação até a última página;
- cinco itens por página no Top Conexões;
- intervalos vazios permanecendo em zero;
- conexões locais ausentes até a inclusão explícita.

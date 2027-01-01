# Tela e API de DNS

A tela DNS reúne o estado operacional do Unbound, métricas e cache, configuração
dos resolvers DNS-over-TLS, blocklists RPZ e overrides manuais. A implementação
nativa vive em `webui/src/features/dns` e é usada somente em `/app`; o painel
histórico em `/dashboard` continua preservado como fallback.

## Implementação Vue nativa

```text
webui/src/features/dns/
├── DnsView.vue       # abas, indicadores, cache, formulários e listas
├── useDns.ts         # lifecycle, polling, ações e feedback
├── dns.api.ts        # contratos HTTP e leitura de erros
├── dns.utils.ts      # normalização e apresentação
├── dns.css           # estilos com escopo e responsividade
└── types.ts          # contratos TypeScript
```

`page-dns` continua sendo ativada pela navegação existente. Um
`MutationObserver` inicia a carga e a atualização de status, métricas e cache a
cada 15 segundos apenas enquanto a tela está visível. Ao sair da tela, o timer
é encerrado. O cache é consultado somente quando o Unbound está ativo; com o
serviço parado, a tela usa uma coleção vazia em vez de produzir um erro 502.
O Net-Daemon aplica a mesma regra defensiva para clientes diretos da API.

## Visão geral e serviço

A aba **Visão Geral** apresenta:

- total reportado por `queries_total`, mantendo o rótulo histórico
  `Queries/min`;
- taxa de acerto, hits e misses do cache;
- bloqueios aplicados pelo RPZ (`nxdomain`, `nodata` e `drop`), sem contar
  NXDOMAIN comuns ou limitação de taxa como bloqueio de lista;
- quantidade de domínios das listas habilitadas;
- estado do serviço Unbound;
- eventos recentes recebidos por dnstap, com horário, cliente e decisão exata.

A tabela de eventos pode ser pesquisada por domínio ou cliente e filtrada entre
todos, bloqueados e permitidos. Bloqueios recebem a tag
**BLOQUEADO · DNS**. A ação **Permitir domínio** cria uma whitelist manual,
recompõe a RPZ agregada e recarrega o Unbound na mesma operação. Se a exceção
for salva mas a aplicação falhar, a interface informa os dois estados sem
afirmar que a política já está ativa. O resultado filtrado é paginado em 10
eventos por padrão, com opções de 20 e 50; busca, filtro ou mudança do limite
retornam à primeira página.

Estados `active`, `inactive`, `masked`, `failed` e `unknown` possuem rótulo e
orientação próprios. A indicação na barra lateral é atualizada pela feature. Os
botões Start, Stop e Reload bloqueiam reenvios enquanto a operação está em
andamento e apresentam o erro devolvido pelo backend.

```http
GET  /api/dns/status
POST /api/system/services/unbound/start
POST /api/system/services/unbound/stop
POST /api/system/services/unbound/restart
GET  /api/dns/stats
GET  /api/dns/cache
```

**Recarregar config** mantém o comportamento anterior e executa
`POST /api/blocklists/update`, porque a RPZ agregada e os overrides são
reconstruídos por essa transação.

## Upstream DNS-over-TLS

```http
GET  /api/dns/upstream
POST /api/dns/upstream
```

Perfis suportados:

| Perfil | Uso |
|---|---|
| `quad9-cf` | Quad9 e Cloudflare |
| `quad9` | somente Quad9 |
| `cf` | somente Cloudflare |
| `custom` | endpoints DoT informados manualmente |

No perfil personalizado, cada linha segue `IP@PORTA#HOSTNAME`. O Manager
persiste a configuração e solicita o reload do Unbound.

O campo **Perfil de Upstream** usa `UiSelect.vue`: a lista é renderizada com o
tema do SECENTRAL, suporta mouse e teclado e não depende mais do `<select>` do
navegador. A confirmação ao parar o Unbound também pertence à aplicação Vue e
explica o impacto sobre a resolução local antes de enviar a ação.


## Compatibilidade com NetworkManager e systemd-resolved

Quando `systemd-resolved` está presente, o Net-Daemon mantém o stub local em
`127.0.0.53`, grava o drop-in global do SECENTRAL e também configura a interface
protegida — ou a WAN no modo Gateway — com:

```text
DNS: 127.0.0.1
Domínio de roteamento: ~.
Rota DNS padrão: sim
```

A configuração por interface é necessária porque NetworkManager pode manter um
DNS recebido por DHCP com precedência sobre o valor global. O início do Unbound
só é confirmado depois de uma consulta NSS aumentar o contador real de queries
do serviço. Ao parar o serviço, `resolvectl revert <interface>` devolve a
interface ao sistema operacional antes da remoção do drop-in e do restart do
`systemd-resolved`.

O SQLite é a fonte de estado desejado. No boot, o Manager envia a configuração
persistida ao Net-Daemon, que regenera os fragmentos gerenciados do Unbound,
valida, recarrega o serviço e confirma o caminho real com o contador de
consultas. Depois do boot, uma convergência leve a cada dez segundos verifica
o DNS por interface. Se uma renovação DHCP, troca de Wi-Fi ou reconexão do
NetworkManager substituir `127.0.0.1`/`~.`, o SECENTRAL reaplica somente o
estado desviado e comprova novamente que a consulta chegou ao Unbound. Um
Unbound desativado intencionalmente não é iniciado pelo monitor.

### Porta DoT local acompanhando o serviço

No modo Gateway, o controle **DNS-over-TLS (DoT) Local na LAN** é estado desejado do serviço,
não uma regra permanente criada pelo instalador. Depois que o fragmento TLS é
validado e o Unbound está respondendo, o Net-Daemon abre TCP/853 somente na
interface LAN do Gateway. Desativar a opção ou parar o Unbound esvazia a cadeia
`dns_input` e fecha essa permissão. Se certificado, listener, reload ou regra de
firewall falhar, a operação não é apresentada como concluída e o estado anterior
é restaurado.

Essa entrada local é independente do tráfego encaminhado: o DoT upstream usado
pelo próprio Unbound sai pela cadeia OUTPUT, e a proteção Anti-Bypass abaixo atua
apenas em clientes que tentam encaminhar TCP/UDP 853 da LAN para a Internet.

### Anti-Bypass no Gateway

Quando **Bloquear bypass de DNS** está habilitado e o Unbound está ativo, o
Net-Daemon mantém duas cadeias nftables próprias:

- DNS clássico TCP/UDP porta 53 originado na LAN e em cada rede DHCP ativa
  (VLANs incluídas) é redirecionado para o
  Unbound local; o IP originalmente solicitado continua observável no
  conntrack;
- DNS-over-TLS e DNS-over-QUIC externos em TCP/UDP porta 853 são registrados
  via NFLOG e bloqueados antes das permissões gerais LAN → WAN, nas mesmas
  interfaces;
- DNS-over-HTTPS em porta 443 não é classificado apenas pela porta e permanece
  uma camada futura baseada em inteligência de destinos.

A cobertura acompanha as redes DHCP: ativar ou remover uma VLAN atualiza as duas
cadeias na mesma transação. O Unbound escuta no gateway de todas essas redes,
inclusive nas que anunciam um DNS externo, pois suas consultas também são
redirecionadas. Uma VLAN sem DHCP do SECENTRAL não tem resolvedor local e não é
coberta pelo Anti-Bypass.

O estado exibido separa a opção persistida da política efetivamente encontrada
no kernel. Salvar a configuração, reiniciar o firewall, reconectar a WAN ou
reiniciar o equipamento não deve remover silenciosamente essas cadeias.

## Blocklists DNS

A tela usa uma consulta própria:

```http
GET /api/blocklists?category=dns
```

Isso elimina o acoplamento histórico com `blocklistData` e
`renderDNSListsFromAPI()` da tela geral de Blocklists. Cada lista pode ser
habilitada/desabilitada ou atualizada. Uma fonte personalizada exige um nome
estável escolhido pelo administrador e uma URL HTTPS; o formato é detectado
automaticamente:

```http
POST /api/blocklists
PUT  /api/blocklists/{id}
POST /api/blocklists/{id}/update
POST /api/blocklists/update
```

O endpoint de atualização individual recompõe a política a partir de todas as
fontes habilitadas; a RPZ é uma transação agregada. Detalhes de tradução,
precedência e rollback estão em [Blocklists DNS e Unbound RPZ](blocklists.md).

## Overrides manuais

```http
GET    /api/dns/overrides
POST   /api/dns/overrides
DELETE /api/dns/overrides/{id}
```

Whitelist e blacklist são separadas por `type=white|black`. Respostas nulas ou
com formato inesperado são normalizadas para uma coleção vazia, mantendo a
correção da instalação sem overrides. Adicionar ou remover uma entrada não
aplica a RPZ isoladamente: a interface orienta o administrador a usar
**Sincronizar Agora**. A ação operacional originada em um evento bloqueado é a
exceção: ela sincroniza imediatamente para que o domínio possa ser testado logo
após a confirmação.

## Estados defensivos

- carregamento e nova tentativa por área;
- normalização de payloads e listas vazias;
- bloqueio global de atualizações de listas enquanto a transação agregada está
  em andamento, além do bloqueio por serviço e override;
- erro persistente com a causa devolvida pelo Net-Daemon e aviso explícito
  quando uma cópia validada da fonte foi usada;
- atualização periódica sem notificação ruidosa quando o Unbound está parado;
- atualização da lista DNS independente da subguia de Blocklists IP do
  Firewall;
- formulários e tabela adaptados a telas estreitas;
- feedback local sem depender de `showToast()` do runtime clássico.

## Roteiro mínimo para a VM

1. Abrir `/app`, entrar em **DNS** e comparar as três abas com `/dashboard`.
2. Iniciar e parar o Unbound, incluindo o estado inicialmente mascarado.
3. Confirmar status, ponto da barra lateral, métricas e cache após 15 segundos.
4. Trocar os perfis Quad9/Cloudflare e testar um upstream personalizado.
5. Cadastrar, habilitar, desabilitar e atualizar uma blocklist DNS.
6. Adicionar/remover whitelist e blacklist e aplicar com **Sincronizar Agora**.
7. Abrir **Firewall → Blocklists IP** e confirmar que ela não apresenta fontes
   DNS nem interfere nos filtros da tela DNS.
8. Repetir operações em hardware lento e confirmar que não há envio duplicado.
9. Em Gateway, habilitar o Anti-Bypass e executar de um cliente LAN
   `dig @1.1.1.1 example.com`; a resposta deve vir pelo Unbound e o dnstap deve
   registrar o IP real do cliente.
10. Trocar a rede WAN e, após no máximo dez segundos, confirmar que
    `resolvectl dns`/`resolvectl domain` voltaram a apontar a interface WAN para
    `127.0.0.1` e `~.`.

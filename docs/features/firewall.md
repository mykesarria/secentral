# Tela e API de Firewall

A tela de Firewall administra as regras persistidas no SQLite e solicita sua
aplicação atômica ao nftables pelo Net-Daemon. A mesma interface atende os modos
Host e Gateway; as chains determinam onde cada política atua.

## Arquitetura

```mermaid
flowchart LR
    UI["FirewallView.vue"] --> API["Manager /api/firewall"]
    API --> DB["SQLite"]
    API --> IPC["IPC Unix tipado"]
    IPC --> Daemon["Net-Daemon"]
    Daemon --> NFT["nftables"]
```

O navegador nunca acessa nftables, SQLite ou o socket privilegiado diretamente.
O Manager valida a entrada, persiste o estado e envia a coleção tipada de regras
ao Net-Daemon.

## Implementação Vue nativa

```text
webui/src/features/firewall/
├── FirewallView.vue       # guias, regras, tabela e modal
├── useFirewall.ts         # estado, busca, CRUD e feedback
├── firewall.api.ts        # contratos HTTP e erros de validação
├── firewall.utils.ts      # normalização, filtro e payloads
├── firewall.css           # estilos com escopo da feature
└── types.ts               # contratos TypeScript
```

A guia **Blocklists IP** incorpora
`features/blocklists/IpBlocklistsPanel.vue` à tela Firewall. Ela não cria uma
segunda página na barra lateral e consulta somente
`GET /api/blocklists?category=ip`. As listas DNS/RPZ continuam na tela DNS.

Em `/app`, Firewall é importado diretamente de `src/features`. Seu controlador
JavaScript clássico é retirado do runtime de compatibilidade. O modal
`rule-modal`, antes global, passa a pertencer à própria feature e também é
retirado dos overlays gerados para impedir IDs e eventos duplicados.

O HTML completo anterior continua byte a byte em `/dashboard`, inclusive o
modal e as funções clássicas, para comparação e fallback.

## Chains e políticas padrão

| Guia | Chain | Política apresentada |
|---|---|---|
| Entrada | `input` | bloquear |
| Encaminhamento | `forward` | bloquear |
| Saída | `output` | permitir |

A busca filtra a chain selecionada por nome, descrição, protocolo, endereços,
portas, ação e autor. Os contadores de regras ativas e desabilitadas consideram
a coleção completa, como na versão anterior.

Os cartões **Matches hoje** e **Drops hoje** permanecem com `—`: a API atual
não fornece contadores por regra ou por chain. A migração não inventa métricas.

### Política inicial do modo Host

Uma instalação Host nova usa postura `default-deny` para entrada. As regras
`def-ssh`, `def-web`, `def-icmp` e `def-dns` são criadas como modelos visíveis,
mas **desabilitadas**. Assim, a presença de um serviço em escuta não publica a
porta automaticamente. Permanecem habilitados loopback,
`established,related`, respostas DHCPv4/DHCPv6 de cliente restritas à interface
Host e duas regras estruturais ICMPv6: tipos 1-4 (erros/PMTU) e 134-136
(Router Advertisement e Neighbor Discovery). Essas regras não aceitam
`echo-request`, portanto não equivalem a liberar ping. O acesso local ao Manager
funciona por loopback.

O seed é executado uma única vez. Em upgrades, o SECENTRAL não volta a aplicar
os defaults de instalação: uma regra anteriormente habilitada, removida,
restringida ou movida para outra porta continua com o estado persistido no
SQLite. A política de recovery segue o estado confirmado e não recria SSH,
WebUI ou ICMP de diagnóstico quando essas permissões estão ausentes/desabilitadas;
apenas o controle IPv6 estrutural permanece como invariável de funcionamento.

## Operações

### Blocklists IP

O catálogo inicial contém Spamhaus DROP, FireHOL Level 1 e Abuse.ch Feodo
Tracker. Todas são inseridas desativadas por padrão; o operador habilita apenas
as fontes necessárias e usa **Atualizar e aplicar** para baixar, validar,
normalizar e instalar os endereços no conjunto nftables.

A subguia apresenta somente dados reais:

- entradas das listas IP habilitadas;
- quantidade de fontes habilitadas e cadastradas;
- data mais recente devolvida pela API;
- contagem individual, URL, descrição e estado de cada fonte.

Não são exibidos totais artificiais de drops porque ainda não existe
contabilidade por origem da blocklist. Fontes pré-configuradas não podem ser
removidas pela interface; fontes personalizadas aceitam URL HTTPS e formato
IP/CIDR. Além de um endereço ou prefixo por linha, o backend reconhece o formato
tabular oficial da DShield, validando o endereço inicial, final e tamanho do
prefixo antes de gerar a regra.

O enforcement usa dois conjuntos independentes: `blocklist_ipv4`, do tipo
`ipv4_addr`, e `blocklist_ipv6`, do tipo `ipv6_addr`. Prefixos das duas famílias
são validados, compactados e instalados na mesma transação Netlink. As regras
que consultam esses conjuntos possuem contadores de pacotes e bytes, visíveis
com `nft list chain inet secentral input|output|forward`.

### Listar

```http
GET /api/firewall/rules
```

A interface normaliza respostas vazias e reapresenta falhas com uma ação de
nova tentativa.

### Criar e editar

```http
POST /api/firewall/rules
PUT /api/firewall/rules/{id}
```

O modal preserva nome, família, protocolo, ação, origem, destino, porta e
descrição. A família pode ser **IPv4 + IPv6**, **Somente IPv4** ou **Somente
IPv6**. Regras dual-stack sem endereço específico geram uma variante por
família; um endereço explícito restringe a compilação à família correspondente.
Origem e destino de famílias diferentes são rejeitados antes de chegar ao
Net-Daemon. Protocolo, família e ação usam a lista expansível compartilhada do
SECENTRAL, sem `<select>` nativo.

Em instalações existentes, a migração marca regras personalizadas anteriores
como `ipv4`, preservando exatamente o alcance que elas tinham. As regras
estruturais de loopback/estado, ICMP, SSH, painel e DNS passam a `any`; a regra
de cliente DHCP permanece `ipv4`.

## Limites IPv6 desta etapa

- filtragem `input`, `output` e `forward`: IPv4 e IPv6;
- regras ICMP em família dual: ICMP no IPv4 e ICMPv6 no IPv6;
- blocklists IP e bloqueio rápido em Conexões: IPv4 e IPv6;
- conntrack, interfaces, rotas e consultas DNS AAAA: preservam endereços IPv6;
- port forwarding/NAT continua IPv4; NAT66 não é criado implicitamente;
- DHCPv6, Router Advertisement e configuração de prefix delegation continuam
  para uma fase própria de rede IPv6.

No modo Gateway, o Net-Daemon sincroniza os controles de encaminhamento IPv4 e
IPv6. Se IPv6 estiver habilitado no host, o tráfego encaminhado passa pela mesma
chain `forward` da tabela `inet`; não existe uma chain permissiva paralela.
Durante uma edição, prioridade, estado habilitado e porta de origem que não
aparecem no formulário são preservados no payload.

Erros `422` são apresentados com os campos devolvidos pelo validador, em vez de
um alerta genérico. Enquanto o salvamento está em andamento, fechamento e
envio repetido ficam bloqueados.

### Habilitar e desabilitar

A API de atualização exige uma regra completa. A interface reconstrói o
payload tipado, preserva os campos existentes e normaliza espaços em listas de
portas antes do `PUT`.

### Excluir

```http
DELETE /api/firewall/rules/{id}
```

A confirmação anterior foi preservada em um diálogo Vue tematizado. Cliques
repetidos são ignorados até o término da operação.

### Aplicar

```http
POST /api/firewall/apply
```

O Manager lê todas as regras persistidas e envia o conjunto ao Net-Daemon para
aplicação atômica. A tela apresenta estado ocupado e o erro real devolvido pela
API.

## Regras estruturais protegidas

Regras com `system_match` representam semânticas que não podem ser expressas
somente pelos campos comuns, como loopback e `established,related`. O backend
já recusa sua alteração ou exclusão. A implementação Vue reflete essa garantia:

- mantém a tag `SISTEMA`;
- desabilita toggle, edição e exclusão quando `system_match` está presente;
- explica a proteção no título do controle;
- permite alterar regras originadas do sistema que não possuem
  `system_match`, como antes.

As regras semânticas `def-lo`, `def-est` e `def-fwd-est` continuam protegidas.
As regras iniciais de gerenciamento `def-ssh` e `def-web` **não** são
anti-lockout oculto: podem ser editadas, desabilitadas ou removidas como qualquer
outra política. Isso permite que o administrador mova SSH/painel para outra
porta, coloque o painel atrás de um proxy reverso ou substitua as regras por uma
política de administração mais restritiva. Enquanto existirem como regras PASS
habilitadas, elas continuam servindo somente como bypass de NFQUEUE para o
tráfego de gerenciamento correspondente; não recebem prioridade especial antes
das blocklists.

O papel `operator` possui o ciclo completo de CRUD/aplicação das regras de
Firewall. A exclusão, que anteriormente exigia `admin`, foi alinhada às operações
de criar, editar, alternar e aplicar. A proteção de invariantes `system_match` é
aplicada no backend independentemente do papel.

## Paridade e lifecycle

- todos os IDs da tela e do modal legado são exigidos pelo verificador;
- handlers HTML inline são proibidos na feature nativa;
- os trechos clássicos promovidos não podem permanecer no runtime;
- a navegação continua usando `page-firewall` e a classe `active`;
- as regras são carregadas na montagem e atualizadas ao entrar novamente na
  tela;
- o fallback incorporado continua idêntico à fonte legada.

## Roteiro mínimo para a VM

1. Comparar `/app` e `/dashboard` nas três chains.
2. Criar regras `PASS`, `DROP` e `REJECT`.
3. Editar uma regra e confirmar a preservação do estado habilitado.
4. Alternar uma regra e recarregar a página.
5. Filtrar por nome, IP, porta e protocolo.
6. Excluir uma regra com confirmação.
7. Executar **Aplicar agora** e conferir o nftables.
8. Confirmar que regras estruturais possuem ações desabilitadas.
9. Testar erros de validação e cliques repetidos em uma VM lenta.

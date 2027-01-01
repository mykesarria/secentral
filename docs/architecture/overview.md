# Arquitetura e estrutura do projeto

## Objetivo

SECENTRAL oferece a mesma base de administração para duas topologias:

- no modo **Host**, protege o próprio sistema;
- no modo **Gateway**, protege o firewall e encaminha tráfego entre LAN e WAN.

A diferença de modo é uma decisão de domínio usada pela validação, classificação
de conexões e compilação das regras. Ela não cria duas aplicações distintas.

## Processos e limites de privilégio

```mermaid
flowchart TD
    Browser["Navegador"] --> Manager["secentral-manager<br/>API, UI, autenticação e SQLite"]
    Unbound["Unbound<br/>DNS e dnstap"] --> Manager
    Tetragon["Tetragon eBPF<br/>módulo futuro e opcional"] -.-> Manager
    Manager -->|"IPC Unix tipado"| Daemon["secentral-netdaemon<br/>processo privilegiado"]
    Daemon --> Kernel["Linux<br/>nftables, conntrack, interfaces e /proc"]
    Daemon --> Dnsmasq["dnsmasq isolado<br/>DHCPv4, DHCPv6 e RA"]
```

### `secentral-manager`

- executa sem `CAP_NET_ADMIN`;
- atende a API HTTP, autenticação e interface;
- mantém o estado administrativo no SQLite;
- recebe eventos dnstap e correlaciona DNS com conexões;
- envia operações tipadas ao Net-Daemon por socket Unix privado.

### `secentral-netdaemon`

- é o único processo com acesso privilegiado de rede;
- lê conntrack e informações de processo em `/proc`;
- aplica regras de firewall, NAT, blocklists IP e configuração de serviços;
- valida a solicitação recebida antes de alterar o estado do sistema.

Essa divisão reduz o código exposto à rede que possui privilégios no host.

Tetragon está documentado como módulo futuro e opcional. Quando implementado,
será um processo privilegiado separado, acessado pelo Manager por socket Unix.
Ele observará o runtime do próprio Host ou appliance Gateway; não fará parte do
caminho obrigatório do firewall e não substituirá Suricata ou nftables.

## Fontes de verdade

| Estado | Fonte de verdade | Aplicação |
|---|---|---|
| regras de firewall e NAT | SQLite | Manager envia o estado tipado ao Net-Daemon |
| política DNS/RPZ | fontes habilitadas e estado persistido | Net-Daemon gera e valida a zona do Unbound |
| conexões ativas | `nf_conntrack` | Net-Daemon coleta; Manager enriquece e expõe |
| histórico de conexões | SQLite | Manager persiste o fechamento dos fluxos |
| histórico numérico da Dashboard | SQLite | Manager amostra a cada 30 s e agrega por período |
| perfis, VLANs, rotas e DHCP | SQLite | Manager restaura a topologia; Net-Daemon aplica via Netlink/systemd |
| interfaces, rotas e vizinhança atuais | kernel Linux | Net-Daemon lê via Netlink e remove pseudo-dispositivos multicast |
| fixture histórico de migração/paridade | `webui/legacy` | ferramentas validam referências visuais; não é servido nem incorporado como painel |
| todas as telas Vue | `webui/src/features` | Vite importa diretamente na aplicação |
| interface Vue de produção | `cmd/manager/web/app` | Vite gera; Go incorpora no Manager |

Arquivos gerados não devem se tornar uma segunda fonte de verdade.

## Organização do repositório

```text
.
├── cmd/
│   ├── manager/             # entrypoint do plano de controle
│   └── netdaemon/           # entrypoint privilegiado
├── internal/                # pacotes Go não importáveis externamente
├── webui/
│   ├── legacy/              # fixtures históricos não servidos
│   ├── src/features/        # todas as telas Vue nativas
│   ├── src/shared/          # infraestrutura do frontend nativo
│   ├── src/generated/       # composição e shell produzidos pelo sincronizador
│   ├── tools/               # geração, paridade e limpeza de build
│   └── public/generated/    # bootstrap/compatibilidade gerados, sem dashboard legado
├── configs/                 # modelos de configuração do sistema
├── installer/               # instalação
├── scripts/                 # validação e diagnóstico
└── docs/                    # documentação organizada por finalidade
```

O layout Go de `cmd`, `internal`, `configs` e `installer` é deliberadamente
convencional. Novas separações devem acompanhar um limite real de domínio, de
privilégio ou de ciclo de vida; mover arquivos apenas para reduzir a quantidade
visual de itens aumenta acoplamento e custo de navegação.

## Dependências internas

- `cmd/*` pode importar `internal/*`;
- pacotes em `internal` não devem importar entrypoints de `cmd`;
- acesso privilegiado do Manager passa por `internal/ipc`;
- o pacote `internal/netlink` não deve ser usado diretamente pela interface ou
  por handlers HTTP;
- a interface consome contratos da API, nunca SQLite ou sockets do sistema.

## Alterações seguras

Antes de integrar uma mudança:

1. preserve o limite Manager/Net-Daemon;
2. mantenha Host e Gateway cobertos por testes separados quando a semântica
   divergir;
3. não edite saídas geradas como fonte;
4. atualize a documentação da funcionalidade;
5. execute `./scripts/verify.sh` e registre claramente qualquer teste não
   executado.

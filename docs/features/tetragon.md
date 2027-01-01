# Tetragon eBPF

## Estado

**Fase inicial de observabilidade implementada.**

A tela `/app` consulta o estado real do kernel, BTF, bpffs, Kernel Lockdown,
binários, serviço e log JSON local do Tetragon. Eventos exibidos são lidos do
log atual, normalizados e redigidos antes de deixarem o Net-Daemon. A interface
não instala pacotes, não expõe o socket gRPC e não aplica políticas.

A partir da Central de Segurança, a entrada principal fica imediatamente
depois de **IDS/IPS** e usa o rótulo **Segurança**:

```text
IDS/IPS → Segurança → Rede
```

A rota pública canônica é `#/security`. Tetragon é uma subguia local da Central e, assim como as subguias de Configurações, sua seleção não altera a URL. O alias legado `#/tetragon` continua aceito e é normalizado pelo shell para `#/security`. `SecurityView` mantém as APIs e o limite operacional do Tetragon.

## Papel no SECENTRAL

Tetragon complementa o firewall; não substitui Suricata, nftables, conntrack ou
Unbound.

| Camada | Componente | Responsabilidade |
|---|---|---|
| runtime Linux | Tetragon | processos, arquivos, credenciais, capabilities, módulos, programas eBPF e sockets associados a processos locais |
| inspeção de pacotes | Suricata | detecção e prevenção por assinatura no tráfego observado |
| aplicação de rede | nftables | filtragem, NAT e bloqueio de endereços/portas |
| estado de conexões | conntrack | fluxos ativos, contadores e estados de transporte |
| resolução DNS | Unbound | resolução, cache, RPZ e blocklists de domínio |

A observabilidade de rede do Tetragon é orientada ao processo que criou ou
aceitou um socket. Ela é útil para conexões originadas ou terminadas no próprio
sistema, mas não transforma o Tetragon em IDS de pacotes encaminhados.

## Escopo Host e Gateway

| Modo | Escopo pretendido do Tetragon | Fora do escopo |
|---|---|---|
| Host | máquina protegida, seus processos, arquivos, privilégios, kernel e sockets locais | inspeção profunda de pacotes como substituta do Suricata |
| Gateway | integridade do appliance, serviços do SECENTRAL e conexões do próprio firewall | tráfego LAN/WAN apenas encaminhado, salvo quando também houver um evento local relacionado |

No modo Gateway, o módulo protege o **firewall como máquina Linux**. Suricata,
nftables e conntrack continuam responsáveis pelo caminho de encaminhamento.

## Tela operacional inicial

A implementação de runtime continua em `webui/src/features/tetragon` e contém:

- diagnóstico real de kernel, BTF, bpffs, Kernel Lockdown e arquitetura;
- estado do serviço e detecção dos binários `tetragon` e `tetra`;
- sondas explícitas `tetra probe config` e `tetra probe`, auditadas e restritas
  a administrador; a segunda carrega sondas temporárias eBPF;
- eventos do log JSON atual, com pesquisa e filtro por categoria;
- controle manual de início e parada quando o pacote oficial estiver presente;
- explicação dos limites entre Host, Gateway, nftables e Suricata.

O browser não acessa o socket gRPC do Tetragon. O SECENTRAL não instala nem
ativa o Tetragon automaticamente nesta fase. A composição visual passa por
`webui/src/features/security/SecurityView.vue`.

## Arquitetura planejada

```mermaid
flowchart TD
    Kernel["Kernel Linux<br/>eventos eBPF"] --> Tetragon["tetragon.service<br/>processo privilegiado opcional"]
    Tetragon -->|"gRPC por socket Unix"| Manager["secentral-manager<br/>normalização e autorização"]
    Manager --> Store["SQLite<br/>retenção limitada"]
    Manager --> API["API SECENTRAL<br/>status, eventos e políticas"]
    API --> Vue["Tela Vue Tetragon"]
```

Diretrizes:

- Tetragon deve ser um serviço systemd separado e opcional;
- o navegador nunca acessa o gRPC do Tetragon diretamente;
- o Manager consome o socket Unix com permissões restritas e expõe contratos
  HTTP próprios;
- eventos devem ser normalizados antes da persistência;
- o serviço começa desabilitado e em modo de observação;
- a indisponibilidade do módulo não deve derrubar Manager, Net-Daemon,
  firewall, DNS ou Suricata;
- políticas Tetragon devem ter ownership separado das regras nftables.

O pacote oficial usa por padrão
`unix:///var/run/tetragon/tetragon.sock`. A integração deverá confirmar o
caminho da versão escolhida e aplicar grupo/permissões explícitos, sem tornar o
socket público.

## Compatibilidade antes da instalação

A instalação futura deverá executar uma fase somente de diagnóstico:

1. confirmar arquitetura suportada;
2. validar versão e configuração do kernel;
3. verificar BTF, preferencialmente em `/sys/kernel/btf/vmlinux`;
4. executar `tetra probe config`;
5. executar `tetra probe` com privilégio controlado;
6. detectar Kernel Lockdown incompatível;
7. mostrar quais recursos de observação e enforcement estão disponíveis.

Segundo a documentação oficial atual, Tetragon requer Linux 4.19 ou superior,
precisa de BTF e recomenda um kernel estável recente porque nem todos os
recursos existem nos kernels mais antigos. `tetra probe` precisa de root para
carregar os programas de teste. Kernel Lockdown em modo `confidentiality` pode
impedir a carga eBPF.

## Implantação incremental

### Fase 1 — diagnóstico e observação inicial — concluída

- endpoint de compatibilidade sem instalação;
- resultado estruturado de `tetra probe config` e teste eBPF opcional;
- tela de requisitos, bloqueadores e estado de serviço;
- leitura limitada e redigida de eventos reais do log JSON;
- ativação manual somente pelo administrador quando o pacote já estiver
  instalado;
- nenhuma política de observação ou enforcement gerada pelo SECENTRAL.

### Fase 2 — implantação gerenciada

- versão fixa e checksum verificado no instalador;
- unidade systemd instalada, porém desabilitada;
- configuração de filtros e redação no lado do Tetragon;
- retenção, eventos perdidos e métricas do sensor.

### Fase 3 — integração

- filtros, paginação e stream com backpressure;
- correlação com usuário, serviço, conexão e alerta;
- exportação e trilha de auditoria;
- políticas versionadas com validação e rollback.

### Fase 4 — enforcement opt-in

- suporte apenas para kernels aprovados pelo diagnóstico;
- simulação/dry-run antes da ativação;
- confirmação administrativa forte;
- política de recuperação fora da interface;
- rollout independente das regras nftables.

Enforcement não deve ser ativado automaticamente nem como efeito colateral da
instalação.

## Dados sensíveis e segurança

Eventos de execução podem conter argumentos, caminhos, identidades e endereços.
A implementação real deverá:

- redigir tokens, senhas, chaves e parâmetros configuráveis antes de persistir;
- possuir lista de argumentos/campos proibidos;
- limitar tamanho, taxa e retenção;
- registrar acesso e exportação de eventos;
- permitir desabilitar captura detalhada;
- evitar armazenar conteúdo de arquivo;
- documentar o aumento da base confiável causado por um novo serviço
  privilegiado.

## Não objetivos

- substituir Suricata na inspeção de tráfego;
- substituir nftables na política de firewall;
- converter eventos eBPF diretamente em bloqueios de rede sem revisão;
- instalar um agente privilegiado apenas para exibir CPU, memória ou uptime;
- prometer paridade de recursos entre todos os kernels suportados.

## Referências oficiais

- [Instalação como pacote e operação por systemd](https://tetragon.io/docs/installation/package/)
- [FAQ de kernel, BTF, `tetra probe` e Kernel Lockdown](https://tetragon.io/docs/installation/faq/)
- [Observabilidade de rede orientada a processos e sockets](https://tetragon.io/features/network-observability/)
- [File Integrity Monitoring](https://tetragon.io/features/file-integrity-monitoring/)
- [Integridade do sistema operacional](https://tetragon.io/features/operating-system-integrity/)
- [Policy Enforcement](https://tetragon.io/docs/getting-started/enforcement/)
- [Métricas do Tetragon](https://tetragon.io/docs/reference/metrics/)

# SECENTRAL

[English](README.md) | **Português (Brasil)**

> [!WARNING]
> **Projeto em desenvolvimento (0.1.0-dev). Não use em produção.**
>
> - A instalação assume o controle do firewall da máquina: desativa UFW e
>   firewalld e apaga as regras existentes, inclusive as do Docker e do libvirt.
> - O instalador e o desinstalador ainda não foram validados em uma máquina real.
>   Teste somente em uma VM descartável.
> - Não houve auditoria de segurança externa. API, banco e configuração podem
>   mudar sem compatibilidade entre versões.
> - O software é fornecido sem garantia, nos termos da [AGPL-3.0](LICENSE).

SECENTRAL é um firewall Linux com interface web, inspirado na experiência de
OPNsense e pfSense, mas projetado para dois cenários de proteção:

- **Host:** protege somente a máquina onde o SECENTRAL está instalado;
- **Gateway:** atua como firewall de borda para os dispositivos da rede LAN.

![Dashboard do SECENTRAL no modo Gateway](docs/screenshots/dashboard.png)

| Firewall | Rede |
|---|---|
| ![Regras de firewall](docs/screenshots/firewall.png) | ![Interfaces e VLANs](docs/screenshots/rede.png) |
| **DNS** | **Conexões** |
| ![Unbound e eventos DNS](docs/screenshots/dns.png) | ![Fluxos observados](docs/screenshots/conexoes.png) |
| **VPN WireGuard** | **Segurança** |
| ![Túnel e pares](docs/screenshots/vpn.png) | ![Central de Segurança](docs/screenshots/seguranca.png) |

Há também um [tema claro](docs/screenshots/dashboard-claro.png). As capturas usam
dados fictícios.

## Como funciona

No **modo Host**, uma instalação nova é isolada por padrão: `INPUT` usa política
`DROP` e SSH, painel Web, ICMP de diagnóstico e exposição DNS começam
desabilitados. Loopback e conexões `established,related` continuam permitidos;
respostas DHCP de cliente são limitadas à interface Host selecionada e somente
os tipos ICMPv6 estruturais necessários a erro/PMTU, Router Advertisement e
Neighbor Discovery são aceitos. **Echo-request continua bloqueado**. Essas
exceções mantêm a pilha IP funcional sem publicar um serviço. O painel permanece disponível
localmente por loopback (`https://127.0.0.1:1699`). Portas remotas só passam a
ser alcançáveis quando uma regra SECENTRAL correspondente é explicitamente
habilitada/criada. Em atualização, o banco SQLite existente não é resemeado,
portanto as regras e escolhas do operador são preservadas. Quando um upgrade
Host encontra apenas o próprio ruleset SECENTRAL na mesma interface, o ruleset
ativo também é mantido até a reconciliação, evitando uma janela temporária que
feche permissões SECENTRAL já confirmadas.

A instalação assume **propriedade exclusiva do firewall**. UFW, firewalld e
serviços legados de persistência iptables são desativados/mascarados, e o
ruleset ativo anterior é substituído por nftables gerenciado pelo SECENTRAL. O
instalador não tenta mesclar regras de outro firewall. Ele registra o estado
anterior para o [desinstalador](docs/operations/uninstall.md), mas isso não
substitui um backup ou snapshot do sistema, que é responsabilidade do operador.

O projeto separa o plano de controle do plano privilegiado. O Manager atende a
API, a interface, a autenticação e o banco SQLite sem privilégios de rede. O
Net-Daemon é o único processo autorizado a interagir com nftables, conntrack,
interfaces e serviços do sistema.

## Download

Os pacotes estão na [página de releases](../../releases),
cada um com seu SHA-256. São pré-lançamentos para teste. Em uma versão de
desenvolvimento, o instalador compila o código novamente em vez de usar os
binários incluídos.

### Distribuições suportadas

| Distribuição | Suricata | nftables | Situação |
|---|---|---|---|
| Debian 13 | 7.0 | 1.1.3 | Programas testados no CI |
| Ubuntu 24.04 LTS | 7.0 | 1.0.9 | Programas testados no CI |
| Ubuntu 26.04 LTS | 8.0 | 1.1.6 | Programas testados no CI |
| Debian 12, Ubuntu 22.04 | ausente ou 6.0 | | Recusadas pelo instalador |

O CI executa os programas de cada distribuição com a configuração gerada pelo
SECENTRAL. A instalação completa ainda não foi validada em uma máquina real.

## Requisitos de desenvolvimento

- Linux;
- Go 1.26 ou superior;
- Node.js 26 LTS e npm;
- ferramentas Linux opcionais para testes de integração: nftables, conntrack,
  Unbound com dnstap e systemd.

## Primeiros comandos

Instale e gere a interface:

```bash
make frontend
```

Execute a validação completa disponível no ambiente:

```bash
make verify
```

Para uma verificação rápida dos contratos e da organização sem compilar:

```bash
make check-contracts
make docs-check
```

Valide botões, chamadas HTTP, estados e desmontagem das telas em Chromium:

```bash
make test-frontend-behavior
```

A variante `make test-frontend-behavior-optional` executa os contratos e pula
somente a etapa de navegador quando Chromium/Chrome não estiver disponível.

Gere a interface e os dois binários:

```bash
make build-all
```

Gere a fonte executável e as evidências históricas em pacotes separados:

```bash
make package-source
make package-evidence
```

A entrega completa pode ser produzida com:

```bash
make package-release
```

Para usar um arquivo oficial do Go 1.27.5 sem substituir o Go do sistema:

```bash
mkdir -p "$HOME/.local/toolchains/go1.27.5"
tar -xzf go1.27.5.linux-amd64.tar.gz \
  -C "$HOME/.local/toolchains/go1.27.5" --strip-components=1
export PATH="$HOME/.local/toolchains/go1.27.5/bin:$PATH"
export GOTOOLCHAIN=local
go version
./scripts/verify.sh
```

O script baixa as dependências declaradas no `go.mod`, compila o frontend,
executa testes, `go vet` e produz os dois binários. Portanto, a máquina de build
precisa de acesso à Internet na primeira execução ou de um cache de módulos já
preenchido.

### Contrato de firewall por modo

SECENTRAL mantém duas posturas deliberadamente diferentes, e alterações em uma
não devem ser propagadas automaticamente para a outra:

- **Host:** protege a própria máquina com `INPUT DROP` e `OUTPUT ACCEPT`. Uma
  instalação nova não expõe SSH, painel HTTPS, DNS nem ICMP de diagnóstico;
  essas entradas só existem quando o operador as habilita explicitamente.
  Loopback, conexões já estabelecidas e o tráfego de controle indispensável à
  conectividade continuam permitidos de forma restrita.
- **Gateway:** opera como firewall de borda. SSH e painel HTTPS nascem
  habilitados no escopo de gerenciamento escolhido para permitir administração
  do appliance, enquanto `INPUT` e `FORWARD` permanecem fail-closed para o
  restante do tráfego. O escopo pode ser somente LAN ou WAN + LAN.

Em ambos os modos, o SECENTRAL assume propriedade exclusiva do ruleset
`nftables`; firewalls concorrentes são desativados durante o takeover. Upgrades
preservam o desired state já persistido pelo próprio SECENTRAL.

### Provisionamento inicial no modo Gateway

O assistente do instalador atribui WAN/LAN antes de ativar a política do
appliance. A WAN pode preservar o endereço/DHCP já fornecido pelo sistema ou
ser configurada com IPv4 estático; a LAN recebe um IPv4/CIDR administrado pelo
SECENTRAL e pode iniciar um pool DHCP. No primeiro provisionamento interativo, o painel HTTPS fica em **somente LAN**
por padrão; o operador pode escolher **WAN + LAN** quando precisar de
comissionamento pela rede upstream e alterar essa política depois na tela
**Rede**. NAT ou CGNAT anterior ao SECENTRAL continua
exigindo roteamento/encaminhamento no equipamento upstream.

Exemplo não interativo:

```bash
sudo ./installer/install.sh --mode gateway --wan enp1s0 --lan enp2s0 \
  --wan-address-mode static --wan-address 203.0.113.10/29 \
  --wan-gateway 203.0.113.9 --lan-address 192.168.50.1/24 \
  --lan-dhcp on --lan-dhcp-start 192.168.50.100 \
  --lan-dhcp-end 192.168.50.200 --management-access wan-lan
```

Instalações existentes continuam com endereçamento físico em modo
**Sistema/DHCP existente** até que o operador escolha explicitamente
**Estático — SECENTRAL**. A mudança de acesso administrativo também sincroniza
a política de recuperação carregada pelo nftables no próximo boot.

Para remover, devolvendo o firewall, o DNS, o sysctl e os serviços ao estado
registrado antes da instalação (`--dry-run` mostra o que será feito):

```bash
sudo secentral-uninstall --dry-run
sudo secentral-uninstall
```

Os dados são mantidos, a menos que se use `--purge`. Veja
[docs/operations/uninstall.md](docs/operations/uninstall.md).

Para desenvolver somente a interface, com o Manager atendendo em
`127.0.0.1:1699`:

```bash
cd webui
npm ci
npm run dev
```

## Interfaces web

- `/`: autenticação e redirecionamento para a interface principal;
- `/app/`: única interface administrativa, composição Vue com todas as telas e
  o mockup nativo opcional do Tetragon eBPF; Interfaces, Rotas e DHCP ficam
  reunidos em **Rede**;
- `/dashboard` e `/dashboard.html`: removidos; o Manager responde `404`.

## Estrutura do repositório

| Diretório | Responsabilidade |
|---|---|
| `cmd/manager` | processo sem privilégios, API e conteúdo web incorporado |
| `cmd/netdaemon` | processo privilegiado e integração com o Linux |
| `internal` | pacotes internos de domínio e infraestrutura |
| `webui` | fontes, geração, validação e build da interface |
| `configs` | arquivos-base de systemd e Unbound |
| `installer` | instalação e integração com a distribuição |
| `scripts` | diagnóstico e validação do projeto |
| `docs` | arquitetura, funcionalidades, inventários, arquivo e relatórios históricos |

O conteúdo de `cmd/manager/web` é preparado pelo build para ser incorporado ao
binário Go. As telas editáveis de `/app` ficam em `webui/src/features`. O
material em `webui/legacy` é somente fixture histórico de migração/paridade e
não é servido. Os componentes de shell e paridade em `webui/src/generated` são
gerados e não devem ser editados diretamente.

## Segurança e privacidade

- [Política de segurança](SECURITY.md): como relatar falhas e onde ficam os segredos;
- [Privacidade e proteção de dados](docs/privacy.md): o que é gravado, por quanto
  tempo e o que sai da máquina;
- [Como contribuir](CONTRIBUTING.md).

Execute `make privacy-check` antes de publicar qualquer alteração.

## Documentação

Comece pelo [índice da documentação](docs/README.md). A
[visão de arquitetura](docs/architecture/overview.md) descreve os processos,
limites de privilégio e responsabilidades. O fluxo de migração da interface
está em [arquitetura do frontend](docs/architecture/frontend.md), o limite
privilegiado em [Manager / Net-Daemon](docs/architecture/manager-netdaemon.md)
e o controle único de serviços em
[controle canônico](docs/architecture/service-control.md). Inventários de
rotas, IPC e páginas são gerados em `docs/generated`. As funções planejadas
estão separadas em [ideias e releases futuras](docs/roadmap/future-releases.md).

## Configurações

A tela **Configurações** possui backend real para Geral, Serviços, Segurança,
Manutenção, Rede e Sistema. Operações privilegiadas são executadas somente pelo
Net-Daemon; usuários, sessões e backups possuem revogação e validações próprias.
Consulte [Configurações: backend, API e segurança](docs/features/settings-backend.md)
para a matriz de endpoints e o roteiro obrigatório de testes na VM.
A auditoria mais recente está em [Backend, build e integridade](docs/reports/backend-integrity-audit-2026-08-04.md).

A revisão de integridade operacional e desempenho de 2026-08-12 está em [Integridade operacional e desempenho](docs/reports/operational-integrity-performance-2026-08-12.md).


## Polimento visual e carregamento assíncrono

A aplicação Vue usa um shell global e carrega cada tela sob demanda. O build
gera chunks independentes para Dashboard, Firewall, NAT, Conexões, DNS,
IDS/IPS, Segurança, Rede, Configurações e Logs. Execute `npm run check:chunks`
para validar que nenhuma tela voltou ao bundle inicial. A base de tokens e o
`MotionConfig` global estão em `webui/src/app`.

### Padronização visual — Fase 2

A identidade visual compartilhada está em `webui/src/app/design-system.css`.
IDS/IPS e Tetragon são as referências de acabamento; as demais telas mantêm a
própria arquitetura de informação, mas utilizam a mesma linguagem de superfícies,
controles, tabelas, modais, foco e movimento. O Firewall também possui status
real do nftables por meio do Net-Daemon. Consulte o
[relatório da Fase 2](docs/reports/visual-polish-phase-2-2026-08-04.md) e o
[checklist para a VM](docs/testing/visual-polish-phase-2-checklist.md).

### Identidade Fluent 0.3

O redesign Fluent / WinUI 3 amplia o contrato para os temas moderno escuro,
moderno claro e clássico, com Mica estrutural, Acrylic apenas em superfícies
transitórias, micro-iluminação orientada ao ponteiro e efeitos reduzidos
independentes da paleta. A referência completa está em
[identidade visual Fluent](docs/design/secentral-identidade-visual-fluent-design.html).

## Licença

O SECENTRAL é software livre sob a [GNU Affero General Public License v3.0](LICENSE)
(`AGPL-3.0-only`), sem garantia de qualquer tipo. Quem distribuir uma versão
modificada, ou permitir que outras pessoas a usem pela rede, precisa oferecer a
elas o código-fonte correspondente.

As bibliotecas e fontes de terceiros mantêm as próprias licenças, listadas em
[`THIRD_PARTY_LICENSES.txt`](THIRD_PARTY_LICENSES.txt) e em
[`cmd/manager/web/vendor/licenses`](cmd/manager/web/vendor/licenses).

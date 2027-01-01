# 🛡️ Análise do Projeto SECENTRAL

> Firewall Linux com interface web — inspirado no OPNsense/pfSense, com diferencial **Host + Gateway**

---

## Visão Geral

O **SECENTRAL** é um firewall Linux completo com interface web, escrito em **Go** (backend) e **Vue 3 + TypeScript** (frontend). Ele se diferencia de soluções como OPNsense/pfSense por oferecer dois modos de operação integrados:

| Modo | Cenário | Protege |
|------|---------|---------|
| **Host** | Desktop, servidor, VM | Apenas a máquina onde está instalado |
| **Gateway** | Firewall de borda | Toda a rede LAN (WAN ↔ LAN) |

A diferença de modo é uma **decisão de domínio**, não duas aplicações distintas — o mesmo código compila regras, valida conexões e classifica tráfego de formas diferentes conforme o modo selecionado.

---

## Arquitetura — Separação de Privilégios

O grande mérito do projeto é a separação entre **plano de controle** e **plano privilegiado**:

```mermaid
flowchart TD
    Browser["🌐 Navegador"] --> Manager["secentral-manager<br/>API, UI, Auth, SQLite<br/>SEM CAP_NET_ADMIN"]
    Unbound["Unbound DNS<br/>dnstap"] --> Manager
    Manager -->|"IPC Unix tipado"| Daemon["secentral-netdaemon<br/>PROCESSO PRIVILEGIADO"]
    Daemon --> Kernel["Linux Kernel<br/>nftables, conntrack, /proc"]
    Daemon --> Dnsmasq["dnsmasq isolado<br/>DHCPv4/v6 + RA"]
    Daemon --> Suricata["Suricata IDS/IPS"]
```

### `secentral-manager` (sem privilégios)
- API HTTP + autenticação JWT + interface web embedded
- SQLite para persistência de regras, configurações e histórico
- Recebe eventos dnstap e correlaciona DNS com conexões
- Comunica com o Net-Daemon **apenas** via socket Unix tipado

### `secentral-netdaemon` (privilegiado)
- Único processo com `CAP_NET_ADMIN` e `CAP_NET_RAW`
- Aplica regras nftables, NAT, blocklists via **Netlink direto** (sem shell)
- Lê conntrack e `/proc` para métricas em tempo real
- Gerencia Unbound, Suricata e dnsmasq via systemd

---

## Stack Tecnológica

| Camada | Tecnologia | Detalhes |
|--------|------------|----------|
| **Backend** | Go 1.25+ | 2 binários, CGO_ENABLED=0, módulos limpos |
| **Frontend** | Vue 3.5 + TypeScript 6 + Vite 8 | SPA com Chart.js, Lucide icons, fontes self-hosted |
| **Database** | SQLite (modernc.org/sqlite) | Pure Go, sem CGO |
| **Firewall** | nftables via `google/nftables` | API Netlink direta |
| **Rede** | `vishvananda/netlink` | Interfaces, rotas, conntrack via Netlink |
| **DNS** | Unbound + dnstap + RPZ | DNS-over-TLS, blocklists, observação passiva |
| **IDS/IPS** | Suricata (opt-in) | Configuração e alertas EVE |
| **DHCP** | dnsmasq isolado (`port=0`) | Multi-rede, DHCPv6/RA, reservas |
| **Auth** | JWT + bcrypt | Access (15min) + Refresh (7d), RBAC |
| **Install** | Bash + systemd | Ubuntu/Mint/Debian, wizard interativo |

---

## Funcionalidades Implementadas (v0.1.0)

### ✅ Operacionais

| Feature | Estado | Detalhes |
|---------|--------|----------|
| **Dashboard** | Funcional | CPU, RAM, disco, tráfego, DNS, conntrack, serviços, SSE live + histórico |
| **Firewall/nftables** | Funcional | Stateful, IPv4/IPv6, chains input/forward/output, safe-mode rollback |
| **NAT** | Funcional | Port-forward, masquerade gateway, foco IPv4 |
| **Conexões** | Funcional | conntrack real, histórico SQLite, correlação DNS, gráficos temporais |
| **DNS** | Funcional | Unbound, DoT, RPZ, dnstap, overrides, blocklists, cache |
| **Blocklists DNS** | Funcional | RPZ, Spamhaus, OISD, Hagezi, canário anti-poisoning |
| **Blocklists IP** | Funcional | Spamhaus DROP, FireHOL L1, Abuse.ch, conjuntos nftables IPv4/IPv6 |
| **Central de Rede** | Funcional | Interfaces, VLANs 802.1Q, bridges, rotas, gateways IPv4/IPv6 |
| **DHCP** | Funcional | Multi-rede, DHCPv6/RA, reservas MAC/DUID, inventário de dispositivos |
| **IDS/IPS** | Inicial | Suricata integrado, fontes de regras, alertas EVE, opt-in |
| **Instalador** | Funcional | Wizard interativo, auto-detect interfaces, build from source |

### 🔧 Parciais / Mockup

| Feature | Estado |
|---------|--------|
| Usuários/RBAC | Admin e Operator implementados, UI parcial |
| Logs | Estrutura presente, UI parcial |
| Configurações | Backend parcial |
| Tetragon/eBPF | Mockup planejado |
| Interfaces (UI dedicada) | Ponte temporária via Dashboard |

---

## Telas do Frontend (Vue)

```text
webui/src/features/
├── blocklists/       # DNS + IP blocklists
├── connections/      # Conntrack + histórico + analytics
├── dashboard/        # Painel principal com gráficos Chart.js
├── dhcp/             # Servidor DHCP multi-rede
├── dns/              # Unbound, overrides, cache
├── firewall/         # Regras, chains, blocklists IP
├── ids-ips/          # Suricata IDS/IPS
├── interfaces/       # Inventário de interfaces
├── logs/             # Logs do sistema
├── nat/              # Port-forward e masquerade
├── network/          # Central de Rede unificada
├── routes/           # Tabela de rotas
├── settings/         # Configurações
├── tetragon/         # Mockup eBPF
└── users/            # Administração de usuários
```

---

## API REST — Endpoints Principais

| Área | Endpoints |
|------|-----------|
| **Auth** | `POST /api/auth/login\|refresh\|logout` |
| **Firewall** | `GET\|POST\|PUT\|PATCH\|DELETE /api/firewall/rules` + `POST /api/firewall/apply` |
| **NAT** | `GET\|POST\|PUT\|DELETE /api/nat/rules` |
| **DNS** | `GET /api/dns/status\|stats\|events\|cache\|upstream\|overrides` + start/stop |
| **Blocklists** | `GET\|POST\|PUT\|DELETE /api/blocklists` + update |
| **Conexões** | `GET /api/connections` + history + timeline |
| **Dashboard** | `GET /api/metrics` + `GET /api/dashboard/timeline` + SSE `/api/ws/metrics` |
| **Rede** | `GET /api/network/overview` + interfaces/vlans/routes/gateways/dhcp/devices |
| **IDS** | `GET /api/ids/overview\|alerts` + config/start/stop/sources |
| **Config** | `GET\|POST /api/config` |
| **Updates** | `GET /api/system/updates` |

---

## Segurança — Destaques

- **Separação de privilégios** real: Manager nunca toca nftables
- **CSP rígido**: `default-src 'self'`, sem CDN externo, sem analytics
- **Zero shell execution** no Net-Daemon: tudo via Netlink API
- **Safe-mode rollback**: se regras derrubam conectividade, reverte automaticamente
- **Canário de blocklist**: detecta queda/explosão suspeita de domínios (>50% ou >300%)
- **JWT com rotation**: access 15min, refresh 7d, bcrypt para senhas
- **RBAC**: Admin e Operator com permissões por rota
- **File capabilities**: `cap_net_admin,cap_net_raw+ep` apenas no netdaemon

---

## Roadmap

| Release | Foco |
|---------|------|
| **0.2** | Núcleo operacional estável — IDS real, aliases, zonas, auditoria, backup |
| **0.3** | WireGuard, Multi-WAN, QoS, captive portal, LDAP/RADIUS |
| **0.4** | Políticas DNS por dispositivo, inventário fingerprint, quarentena, NetFlow |
| **0.5** | Tetragon/eBPF operacional, correlação processo→DNS→conexão→alerta |
| **1.x** | HA, SD-WAN, OSPF/BGP, gestão central, inspeção TLS opcional |

---

## Pontos Fortes

1. **Arquitetura sólida** — separação Manager/NetDaemon é genuína e bem implementada
2. **Diferencial Host+Gateway** — único produto para proteção local e de borda
3. **Zero dependência de CDN** — completamente self-contained, fontes embedded
4. **Netlink puro** — sem chamar `iptables` ou `nft` como subprocesso
5. **Documentação extensa** — cada feature tem doc, relatório de migração e roteiro de teste
6. **Instalador completo** — wizard, build from source, detecção de interfaces
7. **Dual-stack IPv4/IPv6** — suporte nativo em firewall, conntrack e blocklists
8. **Frontend moderno** — Vue 3 + TypeScript + SSE para dados em tempo real

## Pontos de Atenção

1. **Arquivo único do NetDaemon** — `main.go` com 2237 linhas; candidato a refatoração
2. **Testes de integração Gateway** — validação em topologia real de VMs/VLANs pendente
3. **Funcionalidades parciais** — Logs, Usuários e Configurações ainda precisam de backend
4. **VPN ausente** — WireGuard/OpenVPN planejados para 0.3
5. **NAT66 pendente** — IPv6 NAT adiado até maturidade do caminho nativo

---

> [!TIP]
> O projeto está na versão **0.1.0-V19** e demonstra maturidade arquitetural significativa para um firewall Linux independente. A base está pronta para evoluir incrementalmente seguindo o roadmap definido.

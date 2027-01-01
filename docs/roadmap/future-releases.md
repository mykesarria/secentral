# Ideias e releases futuras

Este documento organiza ideias levantadas a partir do SECENTRAL e de soluções
de referência como OPNsense, pfSense e FortiGate. Ele não promete datas nem
declara como pronta uma função meramente visual. A prioridade continua sendo
ligar frontend, Manager, Net-Daemon, persistência, serviço Linux e validação de
ponta a ponta antes do polimento final.

OPNsense é referência de arquitetura e experiência operacional, não uma
dependência do SECENTRAL. São especialmente úteis o gerador de pares
WireGuard, a separação entre ações privilegiadas e interface, os templates de
configuração e o backup de estado. O SECENTRAL mantém implementação própria em
Go/Linux/nftables e só deverá reutilizar código quando a licença e a atribuição
forem verificadas explicitamente.

Referências oficiais: [WireGuard Road Warrior](https://docs.opnsense.org/manual/how-tos/wireguard-client.html),
[configd](https://docs.opnsense.org/development/backend/configd.html),
[templates](https://docs.opnsense.org/development/backend/templates.html) e
[licença do core](https://github.com/opnsense/core/blob/master/LICENSE).

> O marco publicável atual é regido por
> [`docs/development/SECENTRAL — Roadmap de Estabilização e Publicação.md`](../development/SECENTRAL%20%E2%80%94%20Roadmap%20de%20Estabiliza%C3%A7%C3%A3o%20e%20Publica%C3%A7%C3%A3o.md).
> Esse roadmap promoveu o núcleo WireGuard ao Gate 1; OpenVPN, IPsec e recursos
> avançados de VPN permanecem neste backlog futuro.

## Critério de prioridade

| Faixa | Decisão | Exemplos |
|---|---|---|
| Agora | completa a proposta Host/Gateway e usa a arquitetura atual | Rede, IDS e IPS opt-in, WireGuard, regras auditáveis, backup |
| Próxima | valor operacional alto, mas depende do núcleo estável | OpenVPN/IPsec, Multi-WAN, prefix delegation, métricas e integrações |
| Posterior | exige telemetria, políticas ou laboratório mais maduros | controle por aplicação, quarentena, NetFlow |
| Futuro 1.x | complexidade comparável a produto corporativo/cluster | HA, SD-WAN, roteamento dinâmico, gestão central |

## Estado resumido do projeto

| Área | Estado atual | Decisão |
|---|---|---|
| Modos Host/Gateway | base funcional | ampliar os testes reais de Gateway antes da release estável |
| Firewall/nftables | regras stateful, IPv4/IPv6 e blocklists reais | aliases, zonas, contador/log por regra e apply seguro na 0.2 |
| NAT | implementação operacional, com foco IPv4 | completar diagnóstico e cenários Gateway; NAT66 fica posterior |
| Conexões | conntrack real, histórico, DNS correlacionado e gráficos | identificação de aplicação/processo ganha confiança progressivamente |
| DNS | Unbound, DoT, RPZ, dnstap, overrides e listas funcionais | políticas por dispositivo/rede e proteção DNS avançada na 0.4 |
| Rede | inventário IPv4/IPv6, VLAN/bridge, rotas e DHCP multi-rede com DHCPv6/RA | validar Gateway; bond, prefix delegation WAN e Multi-WAN nas próximas releases |
| Dashboard | telemetria e períodos globais funcionais | polimento e retenção fazem parte da estabilização |
| IDS/IPS | integração inicial/parte visual | próximo módulo: IDS real; IPS somente opt-in depois da validação |
| Segurança / Tetragon | Central S7.3 funcionalmente aceita no Gate 1, com Tetragon, Lynis, chkrootkit, achados e correlações operacionais | correções específicas entram no polimento; enforcement por correlação permanece posterior |
| Usuários, Logs e Configurações | parciais | concluir backend, auditoria e remover demonstrações na 0.2 |
| VPN WireGuard | acesso remoto e site-to-site roteados, provisionamento de pares e firewall simétrico por rede aceitos no Gate 1 | repetir Gateway/WAN/reboot e filial física na regressão do RC; OpenVPN/IPsec e extensão L2 ficam posteriores |
| HA, SD-WAN e captive portal | ainda não implementados | releases posteriores conforme dependências abaixo |

## 0.2 — núcleo operacional estável

- validar a Central de Rede em Host e Gateway, incluindo interfaces físicas,
  VLANs, rotas IPv4/IPv6, DHCPv4/DHCPv6/RA e recuperação de falha;
- integrar Suricata como IDS real e depois IPS explicitamente opt-in, com teste
  de configuração, regras, atualização, alertas e rollback;
- aliases de hosts, redes e portas para reutilização nas regras;
- zonas por interface, grupos de objetos, agendamentos, duplicação e expiração
  de regras;
- contadores, motivo e log por regra, pesquisa e diagnóstico de precedência;
- simulação da regra que permitiria/bloquearia um fluxo e pesquisa de onde cada
  objeto é utilizado;
- aplicação segura de rede/firewall com confirmação e retorno automático quando
  a administração perder conectividade;
- usuários administrativos reais, sessões, auditoria de alterações e níveis
  iniciais de permissão;
- backup/restauração, exportação sanitizada de diagnóstico, migrações de banco
  e atualização controlada do SECENTRAL;
- finalizar Logs e Configurações sem dados de demonstração;
- suíte de integração reproduzível para os modos Host e Gateway.

Tetragon entra primeiro como observação passiva de processos e eventos eBPF.
Bloqueio por política eBPF fica depois da estabilização do IDS/IPS para não
criar dois motores de enforcement difíceis de diagnosticar ao mesmo tempo.

## 0.3 — conectividade e operação corporativa

- ampliar o WireGuard do Gate 1 e acrescentar OpenVPN/IPsec somente depois da
  estabilização do backend inicial;
- monitoramento de gateways, failover, grupos e Multi-WAN;
- prefix delegation WAN/LAN e acompanhamento seguro de renumeração IPv6;
- bond/LACP, endereço estático de interfaces físicas, cliente DHCP, PPPoE e zonas associadas
  às interfaces;
- QoS básico por classe, rede e serviço;
- certificados, MFA e integração inicial com RADIUS/LDAP;
- syslog remoto, webhooks e métricas Prometheus;
- captive portal inicial para visitantes, com vouchers, expiração e limites;
- assistente de diagnóstico de DNS, rota, MTU, gateway e conflitos de DHCP.

## 0.4 — proteção orientada a dispositivos e telemetria

- políticas DNS por dispositivo, rede/VLAN e grupo;
- categorias de conteúdo, controle de DoH conhecido e detecção de túnel DNS/DGA;
- identificação de aplicação com fonte e nível de confiança, aproveitando
  `app_proto` do Suricata quando disponível;
- inventário com base OUI atualizável e fingerprint composto por DHCP, DNS,
  NDP/ARP e telemetria, sem afirmar um sistema operacional com baixa confiança;
- quarentena de dispositivo com fluxo explícito de entrada e saída;
- NetFlow/IPFIX e histórico de tráfego com retenção configurável;
- feeds de inteligência de ameaças com reputação, expiração e origem visíveis.

## 0.5 — diferencial Host + Gateway

- Tetragon/eBPF operacional para processo, usuário, binário, comando e container;
- correlação de processo → DNS → conexão → alerta IDS/IPS em uma linha do tempo;
- regras por processo primeiro em observação e depois com enforcement opt-in;
- explicação do motivo de bloqueio, sugestões de política e resposta controlada;
- quarentena de host/dispositivo com trilha de auditoria e reversão.

## 1.x e releases posteriores

- alta disponibilidade, sincronização de estado e failover de configuração;
- OSPF/BGP e políticas de roteamento avançadas;
- SD-WAN, captive portal e gestão central de múltiplos nós;
- permissões granulares e federação de identidade completas;
- inspeção de conteúdo, antivírus de gateway e integrações sandbox;
- descriptografia TLS somente como módulo opcional, com requisitos legais,
  privacidade, PKI, exceções e custo operacional claramente documentados;
- atualização em cluster, canais de release e rollback de versão.

## Decisões de escopo

- NAT66, tradução IPv6 avançada e prefix translation não entram no núcleo até
  o caminho IPv6 nativo, DHCPv6/RA e os testes Gateway estarem maduros.
- HA, roteamento dinâmico e SD-WAN não devem ser antecipados com dados falsos;
  eles exigem estado distribuído e laboratórios próprios.
- O firewall continua utilizável sem ser uma distribuição inteira: integração
  com Debian, Ubuntu e derivados deve permanecer um requisito de cada módulo.
- Segurança não é uma fase única no fim. Nesta etapa cada função já mantém
  validação, separação de privilégios e rollback; hardening, revisão ampla e
  otimização entram no polimento depois que os fluxos funcionais existirem.

# Central de Rede

A tela **Rede** reúne Interfaces, Rotas e DHCP em uma única área operacional.
Ela substitui as três páginas isoladas e evita que informações do kernel,
configurações persistidas e dispositivos da LAN pareçam inventários sem
relação entre si.

## Interfaces

A subguia inventaria interfaces físicas e virtuais diretamente pelo Netlink e
mostra:

- estado administrativo, portadora, MTU, velocidade e endereço MAC;
- endereços IPv4 e IPv6;
- tráfego, pacotes, erros, quantidade de rotas e gateways padrão;
- tipo, interface pai, master e VLAN ID quando aplicável;
- papel lógico e nome amigável persistidos pelo SECENTRAL.

O operador pode classificar uma interface como WAN, Rede interna, LAN, DMZ,
Visitantes, IoT, Host ou não atribuída, alterar estado/MTU e criar VLANs 802.1Q, bridges e
loopbacks virtuais. Interfaces físicas possuem dois modos explícitos de
endereçamento: **Sistema/DHCP existente**, que preserva NetworkManager,
systemd-networkd/Netplan ou outro gerenciador do host; e **Estático —
SECENTRAL**, no qual o Net-Daemon reconcilia os prefixos IPv4/IPv6 persistidos.
O terceiro modo, **Somente L2/transporte VLAN**, mantém a portadora e as VLANs
filhas ativas, mas remove endereços globais da rede nativa/sem tag. Desativar a
interface pai inteira é recusado enquanto houver uma VLAN filha ativa.
O modo `system` é o padrão de migração para que uma atualização nunca assuma
endereços físicos sem consentimento do operador. Endereços das interfaces
lógicas, membros da bridge e papéis também são persistidos. No boot, o Manager
restaura primeiro essa topologia e os endereços físicos opt-in e somente depois
aplica firewall, NAT, rotas e DHCP. Bond/LACP, PPPoE e zonas de firewall
continuam no roadmap.

Ao criar uma VLAN, a interface recebe automaticamente o nome `<pai>.<ID>` — por
exemplo, `enp43s0.20` — e nunca pode reutilizar exatamente o nome da interface
pai. O endereço estático deve ser um host utilizável do segmento, normalmente
o gateway como `10.77.20.1/24`; `10.77.20.0/24` identifica a rede e é recusado.
Uma mesma placa pode transportar várias VLANs simultaneamente, como
`enp43s0.20`, `enp43s0.30` e `enp43s0.40`; o par pai + ID precisa ser único. O
MAC normalmente ser igual ao da interface pai é comportamento esperado do
802.1Q no Linux e não indica que as VLANs foram fundidas.

Os papéis Rede interna, LAN, DMZ, Visitantes e IoT são categorias reutilizáveis,
não identificadores únicos. Somente Host e WAN permanecem exclusivos. Uma VLAN,
bridge ou dummy criada pelo SECENTRAL também pode ficar sem categoria e ainda
receber um pool DHCP; nesse caso ela continua sendo uma rede interna isolada,
mas sem um rótulo de proteção especializado.

## Provisionamento inicial Gateway

O instalador apresenta um fluxo semelhante ao *Assign Interfaces / Set
interface IP address* de appliances dedicados:

1. seleciona interfaces WAN e LAN distintas, mostrando endereço e link
   observados;
2. para a WAN, preserva o DHCP/configuração atual do sistema ou aceita IPv4
   estático e gateway;
3. configura o IPv4/CIDR inicial da LAN (padrão sugerido
   `192.168.1.1/24`) e rejeita sobreposição com a WAN;
4. oferece um pool DHCP inicial validado para a LAN;
5. escolhe o alcance do painel HTTPS: **WAN + LAN** ou **somente LAN**.

No assistente interativo, **somente LAN** é a opção inicial. O operador pode
selecionar **WAN + LAN** quando ainda estiver conectado pelo lado upstream ou
quando essa exposição administrativa fizer parte do desenho do appliance. Em
automações e upgrades não interativos o padrão também permanece LAN-only,
evitando ampliar uma exposição existente silenciosamente. O acesso pela WAN não atravessa por si só
um NAT/CGNAT anterior ao appliance.

Os parâmetros são gravados como bootstrap e consumidos pelo Manager somente na
criação inicial do banco. Reinícios e reinstalações sobre um banco já configurado
não reexecutam o provisionamento. O Net-Daemon aplica endereços antes de
firewall, rotas e DHCP. A política WAN/LAN do painel é persistida no `def-web` e
também sincronizada atomicamente em
`/var/lib/secentral-privileged/nftables-recovery.conf` depois que o canário de
conectividade do firewall passa. `/etc/nftables.conf` permanece como loader
estático desse estado root-only, mantendo o comportamento de recuperação do
próximo boot coerente com a escolha do operador.

O certificado TLS local inclui os endereços estáticos WAN/LAN desejados mesmo
quando eles ainda não existem no kernel no momento da geração.

## Rotas

A subguia lê as tabelas IPv4 e IPv6 do kernel e diferencia rotas de kernel,
boot, DHCP, estáticas e SECENTRAL. Gateways padrão, interface, métrica, tabela,
estado e inconsistências aparecem sem transformar toda rota detectada em uma
configuração editável.

Rotas criadas na interface são persistidas e recebem o protocolo Linux
reservado pelo projeto (`196`). Ao salvar ou excluir, o Net-Daemon substitui
somente as rotas desse protocolo. Rotas do sistema, NetworkManager, systemd-
networkd e DHCP não são apagadas. Falha de aplicação restaura a configuração
persistida anterior.

## DHCP e dispositivos observados

No modo Gateway, uma instância isolada do dnsmasq, com DNS desativado
(`port=0`), atende várias redes diretamente conectadas. Cada LAN/VLAN possui
estado, pool IPv4, máscara, gateway, DNS, domínio, lease e modo IPv6 próprio:
SLAAC/RA, SLAAC com DHCPv6 stateless ou DHCPv6 stateful. O prefixo IPv6 é
construído a partir da interface para acompanhar renumeração. Reservas IPv4
usam MAC/Client ID; reservas IPv6 usam DUID. A configuração inteira é validada
antes de reiniciar `secentral-dhcp.service`.

Os pools ativos também geram uma política dinâmica e transacional no nftables:
DHCP e DNS local são liberados apenas na interface correspondente, e o IPv4 pode
sair somente dessa interface para a WAN. Tráfego lateral entre duas LANs/VLANs
continua bloqueado até existir regra explícita. Quando o pool anuncia o gateway
como DNS, o Net-Daemon adiciona o endereço daquela VLAN à lista de listeners do
Unbound, valida a configuração e reinicia o resolver; qualquer falha restaura
arquivo, serviço DHCP, listener DNS e firewall anteriores.

No modo Host o servidor permanece indisponível, mas a descoberta passiva
continua exibindo vizinhos IPv4/IPv6 reais. O inventário combina:

- leases emitidos pelo DHCP, com confiança alta;
- vizinhança ARP/NDP válida, com confiança baixa;
- reservas e identificação manual feita pelo operador;
- fabricante básico por OUI e classificação conservadora por hostname.

O inventário tem busca, filtros, paginação de 10, 20 ou 50 itens, presença,
origem, mapa lógico por interface/VLAN, identificação manual, reserva rápida e
remoção de registros offline.
Uma classificação automática é uma inferência, não uma garantia do sistema
operacional do dispositivo.

### O que não é um dispositivo

Entradas IPv4 em `224.0.0.0/4`, IPv6 em `ff00::/8` e MACs multicast como
`01:00:5e:*` e `33:33:*` representam grupos/protocolos de rede, não máquinas.
Elas são descartadas no Net-Daemon, repetidamente validadas no Manager e
filtradas de forma defensiva no frontend. Vizinhos incompletos ou com falha e
endereços sem MAC unicast também não entram no inventário.

Uma expiração de lease igual a zero significa prazo desconhecido ou permanente
e é exibida como tal. Ela nunca deve ser convertida em uma data no ano 1.

Na lista observada durante o desenvolvimento, apenas
`192.168.122.1 / 52:54:00:12:34:56` era um vizinho unicast plausível. Os demais
endereços `224.*`, `239.*` e `ff02::*` eram multicast e não deveriam contar nos
totais.

## Limites desta release

- DHCPv6/RA usa os recursos do dnsmasq e ainda precisa de validação ampla em
  topologias Gateway reais, especialmente prefix delegation vindo da WAN.
- Bond/LACP e PPPoE ainda pertencem ao gerenciador da distribuição.
- IPv6 é inventariado por endereço, rota e NDP, mas um endereço temporário pode
  mudar e não deve ser usado sozinho como identidade do dispositivo.
- A presença é uma fotografia de leases e vizinhança do kernel, não uma varredura
  ativa nem fingerprint profundo.
- O DHCP associa pools a interfaces/VLANs, mas não move um cliente de VLAN. A
  porta do switch, SSID, bridge ou tagging 802.1Q define o segmento real.
- Fabricante e tipo podem permanecer desconhecidos; uma base OUI atualizável e
  fingerprint com múltiplas fontes ficam para releases futuras.
- Antes de usar como gateway único, Interfaces, Rotas, DHCP e VLANs devem ser
  validados em uma topologia de VMs/VLANs com caminho alternativo de acesso.

## Limite de privilégio

O Manager persiste perfis, rotas, configuração DHCP, reservas e identidade dos
dispositivos. Somente o Net-Daemon acessa Netlink e systemd ou escreve a
configuração privilegiada do dnsmasq. A interface web nunca executa comandos
de rede diretamente.

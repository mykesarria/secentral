# VPN WireGuard

## Estado

**WireGuard-first com acesso remoto e site-to-site roteados concluídos e aceitos
funcionalmente no Gate 1 em 2026-08-27. Correções específicas seguem na Etapa 2;
a matriz Gateway/WAN/reboot permanece como regressão obrigatória do Release
Candidate.**

O SECENTRAL gerencia um túnel próprio chamado `secentral-wg0`. OpenVPN, IPsec,
múltiplos túneis e bridging L2 continuam fora desta entrega e permanecem no
roadmap futuro. O acesso a LANs/VLANs é roteado em camada 3; ele não estende o
domínio de broadcast 802.1Q até o cliente remoto.

## Arquitetura e segurança

- o navegador normalmente recebe apenas configuração pública e telemetria
  sanitizada;
- o Manager persiste o estado desejado sem chaves privadas;
- o Net-Daemon gera a identidade local e grava
  `/etc/wireguard/secentral-wg0.conf` como `root:root` e modo `0600`;
- somente a unidade fixa `wg-quick@secentral-wg0` pode ser controlada;
- nenhuma chamada usa shell intermediário ou aceita caminho/unidade arbitrária;
- a configuração, o serviço, a interface e as regras VPN do firewall são
  aplicados como uma transação; falhas restauram arquivo, política, atividade e
  habilitação anteriores;
- ao ativar ou iniciar o túnel, a porta UDP configurada é liberada somente na
  interface WAN/Host antes do serviço subir; ao parar ou desativar, a cadeia
  `vpn_input` é esvaziada e a permissão é removida;
- no modo Gateway, cada par recebe regras IPv4 limitadas às LANs/VLANs
  selecionadas, com Internet via NAT apenas quando explicitamente habilitada; a
  opção Internet libera somente a saída pela WAN e se soma às redes selecionadas,
  sem abrir nenhuma outra LAN/VLAN;
- o gerador possui os modos **Dispositivo remoto** e **Ligação entre filiais**;
  no segundo, recebe redes locais e redes pertencentes à filial, gera o perfil
  remoto uma única vez e aplica regras simétricas local → filial e filial →
  local somente para esses prefixos;
- no modo Host, acesso roteado à LAN/VLAN é recusado porque o forwarding fica
  desativado por contrato;
- o assistente de cliente gera a chave privada aleatória no Net-Daemon, persiste
  somente a chave pública e entrega o perfil privado uma única vez com
  `Cache-Control: no-store`; ao fechar, esse segredo não pode ser recuperado;
- ações e falhas relevantes entram na auditoria administrativa sem copiar
  chaves ou o conteúdo da configuração.

Rotas `0.0.0.0/0` e `::/0` continuam recusadas no `AllowedIPs` do lado servidor,
evitando que um par reivindique todo o roteamento do appliance. Um perfil remoto
pode receber `0.0.0.0/0` somente pelo controle explícito “Internet pelo
SECENTRAL”; nesse caso o tráfego entra por `secentral-wg0`, passa pela regra do
par, restrita à interface WAN, e usa o masquerade da WAN. Destinos internos que
não foram selecionados para o par continuam bloqueados. Redes pertencentes a pares distintos não podem se
sobrepor.

Uma ligação entre filiais é uma VPN **roteada em camada 3**. Ela oferece uma
rede privada dedicada entre os locais, mas não transporta broadcast, DHCP ou
tags 802.1Q como se os switches estivessem no mesmo cabo. Uma extensão literal
de VLAN exigiria VXLAN/GRETAP sobre WireGuard, prevenção de loop e controle de
MTU; isso permanece fora desta release. O gateway remoto também precisa ter
encaminhamento e firewall próprios habilitados para as redes declaradas.

O endpoint público precisa usar a mesma porta fixa configurada no WireGuard. Se
o SECENTRAL estiver atrás de outro roteador NAT, esse equipamento externo ainda
precisa encaminhar a porta UDP até a WAN do SECENTRAL; essa alteração não pode
ser feita automaticamente pelo appliance.

## Contratos

HTTP:

- `GET /api/vpn/overview` — usuário autenticado;
- `PUT /api/vpn/config` — administrador;
- `POST /api/vpn/peers/provision` — administrador, resposta privada de uso único;
- `POST /api/vpn/control/{enable|disable|start|stop|restart}` — administrador.

IPC privilegiado:

- `get_vpn_overview`;
- `apply_vpn_config`;
- `generate_vpn_peer_identity`;
- `control_vpn`.

A visão operacional apresenta backend/versão, instalação, configuração,
atividade, recuperação no boot, interface, endereços, chave pública local,
endpoint dos pares, handshake recente, bytes recebidos/enviados, redes e
problemas de runtime. Ela também confirma porta/firewall, forwarding Gateway e
prontidão do acesso remoto. “Conectado” significa handshake observado nos
últimos três minutos, pois WireGuard não mantém uma sessão tradicional.

## Instalação e regressão física contínua

O instalador inclui `wireguard-tools` por padrão e oferece `--no-wireguard`.
Ele prepara `/etc/wireguard` com modo `0700`, mas não cria nem ativa um túnel.

A implementação foi aceita funcionalmente pelo operador no Gate 1 em 2026-08-27.
Antes de cada Release Candidate, repetir em máquina física:

1. no modo Gateway, salvar `10.44.0.1/24`, porta fixa e endpoint público;
2. criar um cliente automaticamente, importar o perfil fora da rede local e
   confirmar que a chave privada aparece somente nessa resposta;
3. confirmar o túnel com ping ao endereço `10.44.0.1` e observar handshake e
   contadores RX/TX;
4. selecionar uma LAN/VLAN e acessar outro equipamento dessa rede, confirmando
   o caminho remoto → WireGuard → firewall → LAN/VLAN e o retorno;
5. habilitar Internet para um cliente e confirmar o IP de saída/NAT; repetir
   sem essa permissão e confirmar o bloqueio;
6. reiniciar o appliance e confirmar restauração conjunta do túnel e da
   política; parar/desativar e confirmar que `vpn_input` não contém mais a
   permissão UDP da porta configurada;
7. provocar endpoint/chave/rota inválidos e confirmar rollback sem perda do
   acesso HTTPS/SSH ao SECENTRAL;
8. confirmar que a identidade privada local e o perfil privado já descartado
   não aparecem em overview, persistência, auditoria ou diagnóstico;
9. no modo Host, confirmar que uma tentativa de liberar LAN/VLAN é recusada.
10. criar uma ligação entre filiais com uma rede remota não sobreposta, testar
    conexões iniciadas nos dois sentidos e confirmar que uma terceira rede não
    selecionada permanece bloqueada.

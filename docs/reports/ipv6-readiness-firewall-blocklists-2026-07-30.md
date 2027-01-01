# Prontidão IPv6 no Firewall e Blocklists — 2026-07-30

## Resultado

O SECENTRAL deixou de tratar regras do operador como IPv4 de forma implícita.
Firewall, Blocklists IP e o bloqueio rápido da tela Conexões agora possuem um
caminho IPv6 explícito e testável, sem habilitar NAT66, DHCPv6 ou Router
Advertisement por consequência.

## Entregue

- contrato de regra com `family=any|ipv4|ipv6`;
- migração SQLite compatível com bancos existentes;
- compilação nftables separada por família dentro da tabela `inet`;
- offsets corretos dos cabeçalhos IPv4 e IPv6 para origem/destino;
- ICMP lógico compilado como ICMP no IPv4 e ICMPv6 no IPv6;
- `reject` dual-stack por ICMPX;
- conjuntos intervalares independentes `blocklist_ipv4` e
  `blocklist_ipv6`;
- aplicação atômica e limpeza de entradas antigas nas duas famílias;
- retorno e confirmação visual das quantidades aplicadas em IPv4 e IPv6;
- telemetria da Dashboard preservando endereços e gateway IPv6;
- validação de rota estática IPv4/IPv6 com destino e gateway da mesma família;
- bloqueio rápido de IP/fluxo IPv6 em Conexões;
- correlação da política de conexões respeitando a família da regra;
- sincronização do forwarding IPv4/IPv6 no modo Gateway;
- interface do Firewall com seletor e identificação visual da família.

## Compatibilidade da migração

Uma regra personalizada criada antes deste patch continua `ipv4`. Isso evita
que uma regra antiga de permissão ou bloqueio passe a atingir IPv6 sem decisão
do operador.

As regras estruturais de loopback e estados, além de ICMP, SSH, painel e DNS,
são promovidas para `any`. A regra de cliente DHCP permanece `ipv4`.

## Limites deliberados

- DNAT, masquerade e port forwarding continuam IPv4;
- DHCPv6, RA e prefix delegation ainda não possuem backend funcional;
- não há NAT66;
- a configuração automática de endereços/rotas IPv6 ainda depende da
  distribuição;
- a validação contra kernel/nftables real deve ser concluída na VM.

## Validação automatizada executada

- build Vue, paridade e TypeScript: aprovado;
- testes de `validate`, `netlink`, `api`, `store`, Manager e Net-Daemon:
  aprovados;
- `go vet ./...`: aprovado;
- suíte Go completa: todos os pacotes funcionais aprovados; quatro testes que
  abrem sockets Unix não executam no sandbox (`operation not permitted`);
- `bash -n`, `gofmt`, checksums dos módulos e invariantes estáticas do patch
  IPv6: aprovados;
- build estático dos binários Manager e Net-Daemon: aprovado.

Os testes adicionados cobrem IPv6/CIDR, máscara de 128 bits, ICMP/ICMPv6,
famílias incompatíveis, intervalos de blocklist IPv6 e avaliação de política
para uma conexão IPv6.

## Checklist na VM

1. Atualizar e reiniciar Manager/Net-Daemon.
2. Executar `sudo ./scripts/doctor.sh`.
3. Conferir os conjuntos:

   ```bash
   sudo nft list set inet secentral blocklist_ipv4
   sudo nft list set inet secentral blocklist_ipv6
   ```

4. Criar regras de teste IPv4, IPv6 e IPv4 + IPv6 na interface e usar
   **Aplicar agora**.
5. Conferir `sudo nft -a list table inet secentral`.
6. Em Host, testar entrada/saída IPv6 permitida e bloqueada.
7. Em Gateway, testar um cliente LAN com IPv6 e confirmar passagem pela chain
   `forward`.
8. Na tela Conexões, bloquear um fluxo IPv6 e confirmar a nova regra com
   família `IPv6`.
9. Habilitar uma fonte que contenha prefixos IPv6, atualizar as Blocklists IP e
   confirmar elementos no conjunto `blocklist_ipv6`.
10. Repetir DNS AAAA, ICMPv6 essencial e acesso administrativo para descartar
    regressão de descoberta de vizinhos ou anti-lockout.

Somente depois dessa rodada em kernel real o patch deve ser marcado como
validado em produção e a próxima etapa IDS/IPS pode começar.

## Correção FireHOL e DShield

O teste em VM revelou dois formatos de borda que agora possuem cobertura
automatizada:

- FireHOL Level 1 termina com `224.0.0.0/3`; o fim exclusivo dessa rede é
  `2^32` e não cabe em uma chave IPv4. O gerador passa a usar a chave final
  inclusiva do Netlink para intervalos que alcançam o último endereço IPv4 ou
  IPv6.
- DShield Recommended Block List usa colunas tabuladas com endereço inicial,
  endereço final e tamanho do prefixo. O parser valida os três campos e gera o
  CIDR somente quando o intervalo coincide exatamente.

Como as blocklists de IP são consultadas globalmente em `input`, `output` e
`forward`, prefixos locais, loopback, link-local, documentação e multicast são
retirados antes da aplicação. Isso mantém a parte pública da FireHOL disponível
sem bloquear a rede administrativa, inclusive redes libvirt
`192.168.122.0/24`. O resumo da atualização informa quantos prefixos protegidos
foram ignorados.

Os arquivos oficiais baixados em 30/07/2026 foram processados no teste opt-in:

- FireHOL Level 1: 4.586 CIDRs reconhecidos, 4.573 aplicáveis e 13 prefixos
  locais/reservados protegidos;
- DShield Recommended: 20 redes reconhecidas e 20 aplicáveis.

As regras de consulta dos conjuntos agora incluem contadores nftables. Na VM,
o diagnóstico deve usar os nomes reais:

```bash
sudo nft list set inet secentral blocklist_ipv4
sudo nft list set inet secentral blocklist_ipv6
sudo nft list chain inet secentral output
sudo ./scripts/doctor.sh
```

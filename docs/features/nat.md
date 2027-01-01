# Tela e API de NAT

A tela NAT administra regras de Port Forward (DNAT). Cada regra encaminha uma
porta recebida em uma interface WAN para um endereço IPv4 e uma porta interna.
O backend persiste a coleção no SQLite e reaplica todas as regras habilitadas
atomicamente pelo Net-Daemon. O destino pode estar na LAN ou em qualquer VLAN:
o encaminhamento é liberado somente para o IP e a porta da regra, na interface
escolhida pela tabela de rotas, nunca de volta pela interface de entrada.

## Arquitetura

```mermaid
flowchart LR
    UI["NatView.vue"] --> API["Manager /api/nat/rules"]
    API --> DB["SQLite"]
    API --> IPC["IPC Unix tipado"]
    IPC --> Daemon["Net-Daemon"]
    Daemon --> NFT["nftables DNAT"]
```

A interface não acessa nftables nem o socket privilegiado. Criação, toggle e
exclusão passam pela autorização do Manager e pelo contrato tipado do daemon.

## Implementação Vue nativa

```text
webui/src/features/nat/
├── NatView.vue       # indicadores, tabela e modal
├── useNat.ts         # estado, lifecycle, criação e ações
├── nat.api.ts        # contratos HTTP e erros de validação
├── nat.utils.ts      # normalização e resumo de protocolos
├── nat.css           # estilos com escopo e responsividade
└── types.ts          # contratos TypeScript
```

Em `/app`, NAT é importado diretamente de `src/features/nat` e suas funções
clássicas deixam de entrar no runtime. A navegação continua ativando
`page-nat`; um observer do componente carrega os dados quando a tela se torna
ativa, sem polling ou estado global.

`/dashboard` continua byte a byte igual ao HTML legado.

## Modal duplicado no legado

O HTML histórico contém dois elementos com `id="nat-modal"`:

1. o modal dentro de `page-nat`, ligado à API real e com IDs de formulário;
2. um overlay antigo, sem ligação com a API, que não pode ser alcançado pelos
   controles porque o primeiro ID é encontrado antes.

A feature nativa preserva o primeiro e todos os seus campos. O segundo é
retirado apenas de `LegacyOverlays.vue`, evitando ID duplicado no `/app`. Ele
permanece inalterado em `/dashboard` para preservar o fallback.

## Indicadores e tabela

- **Port Forwards Ativos**: regras com `enabled=true`;
- **Desabilitados**: regras com `enabled=false`;
- **Protocolos em uso**: conjunto de TCP/UDP presente nas regras;
- estado vazio e ilustração originais;
- interface WAN, porta externa, destino interno e porta interna;
- protocolo em lista expansível com tema SECENTRAL;
- toggle de habilitação e exclusão com confirmação Vue tematizada.

Os valores permanecem como `—` antes da primeira resposta da API. Respostas
vazias ou nulas são normalizadas para uma lista vazia.

## Operações

### Listar

```http
GET /api/nat/rules
```

### Criar

```http
POST /api/nat/rules
```

Payload:

```json
{
  "name": "Camera DVR Sala",
  "protocol": "tcp",
  "interface": "eth0",
  "ext_port": "8080",
  "int_ip": "192.168.1.50",
  "int_port": "80",
  "enabled": true
}
```

O backend aceita TCP ou UDP, valida o nome da interface, portas e IPv4 interno.
Este contrato continua deliberadamente IPv4 no patch de prontidão IPv6. NAT66
e port forwarding IPv6 não são inferidos de regras IPv4 e exigirão uma fase
própria, sem bloquear a filtragem IPv6 já aplicada pelas chains `inet`.
Erros `422` são apresentados no próprio modal com os campos devolvidos pelo
validador. Campos obrigatórios vazios continuam produzindo
`Preencha todos os campos.` antes do envio.

### Habilitar ou desabilitar

```http
PUT /api/nat/rules/{id}
Content-Type: application/json

{"enabled": false}
```

### Excluir

```http
DELETE /api/nat/rules/{id}
```

A API atual não possui edição de uma regra NAT. A implementação Vue não simula
nem oculta essa limitação: para alterar endereços ou portas, a regra deve ser
recriada.

## Estados defensivos

- carregamento e falha com nova tentativa;
- bloqueio de cliques repetidos por regra;
- formulário bloqueado durante o salvamento;
- modal permanece aberto quando a API rejeita o payload;
- feedback de sucesso e erro;
- tabela horizontalmente rolável em telas estreitas;
- formulário de duas colunas convertido para uma coluna no celular.

## Roteiro mínimo para a VM

1. Abrir `/app` e entrar em **NAT**.
2. Comparar indicadores, estado vazio e tabela com `/dashboard`.
3. Criar um Port Forward TCP e outro UDP.
4. Testar validações de interface, porta e IPv4.
5. Habilitar e desabilitar uma regra.
6. Excluir uma regra com confirmação.
7. Conferir no nftables o DNAT produzido pelo Net-Daemon.
8. Confirmar ausência de IDs duplicados no console/DOM.
9. Repetir ações em hardware lento e verificar que não há envio duplicado.

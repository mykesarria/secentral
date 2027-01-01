# SECENTRAL R7 — correções de integração na VM

## Escopo

Esta revisão corrige falhas observadas no Linux Mint 22.3 entre o Manager, o Net-Daemon, systemd e a interface Web:

1. atualização de blocklists rejeitada pelo campo `description`;
2. ativação do Unbound falhando ao tentar remover `/etc/resolv.conf` dentro do sandbox;
3. ativação persistente do Suricata acionando `update-rc.d` em diretórios somente leitura;
4. controle do Unbound pela tela Configurações ignorando a integração com o resolvedor do sistema;
5. nftables exibido sem dados ou como degradado apesar da tabela `inet secentral` estar ativa;
6. alerta falso na lista de componentes quando o sandbox impede somente a consulta de versão;
7. recolhimento/ocultação das subguias da tela DNS em “Filtros & Blocklists”.

## Alterações

### Blocklists

O contrato IPC `update_blocklists` agora aceita todos os metadados enviados pelo Manager (`description`, `enabled`, `last_fetched` e `entry_count`) sem abandonar a validação estrita do restante do documento.

### Unbound e resolvedor do sistema

- O Net-Daemon detecta quando `/etc/resolv.conf` já usa `systemd-resolved` (`127.0.0.53`, `127.0.0.1` ou link em `/run/systemd/resolve`).
- Nesse caso, a aplicação não remove nem recria `/etc/resolv.conf`; apenas instala o drop-in do `systemd-resolved` apontando para o Unbound.
- A restauração distingue um resolvedor previamente existente de um caminho realmente substituído.
- A tela Configurações > Serviços usa o mesmo fluxo seguro da tela DNS para iniciar, parar e reiniciar o Unbound.

### Suricata e Unbound no boot

Para unidades nativas/híbridas `suricata.service` e `unbound.service`, a habilitação é feita por link systemd validado em `multi-user.target.wants`, sem executar o helper SysV `update-rc.d`. Arquivos comuns existentes nunca são substituídos ou removidos.

### nftables e saúde do sistema

- A saúde funcional continua sendo determinada pela existência da tabela `inet secentral` no kernel, e não por um processo residente.
- A coleta systemd reconhece unidades `oneshot`, usa `ExecMainPID` quando `MainPID=0`, lê CPU acumulada e trata RAM como “não residente”.
- Uma falha ao executar `nft --version` dentro do sandbox não marca o componente como quebrado quando o binário está instalado.

### Interface DNS

As subguias ganharam largura estável, base flexível não recolhível, rolagem local e contenção de largura nos painéis de filtros. O CSS compilado incorporado ao Manager foi atualizado junto com o código-fonte.

## Validações executadas neste ambiente

- `gofmt` nos arquivos Go alterados;
- `go test ./internal/systemd ./internal/model` em cópia compatível com Go 1.23;
- `go test -race ./internal/systemd`;
- `go vet ./internal/systemd ./internal/model`;
- teste do link nativo systemd, incluindo idempotência e recusa de arquivo comum;
- teste da interpretação de unidade `oneshot` com `ExecMainPID`;
- sintaxe dos scripts shell;
- verificação sintática das units systemd (com os avisos esperados de binários ainda não instalados);
- paridade da interface;
- recursos somente locais;
- sistema de temas;
- divisão dos dez chunks assíncronos;
- referências dos assets compilados da tela DNS.

## Limitação de validação local

O ambiente de construção não possui Go 1.25/1.26 nem todos os módulos Go e pacotes npm em cache. Portanto, a suíte Go completa e uma recompilação Vite integral devem ser executadas na VM, onde o instalador já detectou Go 1.26 e os módulos necessários.

## Teste de aceitação na VM

```bash
/usr/local/go/bin/go test ./...
```

Depois da instalação dos novos binários:

```bash
sudo systemctl restart secentral-netdaemon
sleep 1
sudo systemctl restart secentral-manager

sudo journalctl \
  -u secentral-netdaemon \
  -u secentral-manager \
  --since '-5 minutes' \
  --no-pager
```

Critérios:

- blocklists atualizam sem `unknown field "description"`;
- Unbound inicia tanto pela tela DNS quanto por Configurações > Serviços;
- `/etc/resolv.conf` permanece sob a propriedade original do sistema;
- Suricata aplica a configuração sem chamar `update-rc.d`;
- nftables aparece ativo, com CPU/uptime e indicação de serviço não residente;
- a aba Sistema não acusa nftables somente porque a consulta de versão foi bloqueada;
- as subguias DNS permanecem visíveis em “Filtros & Blocklists”.

# Auditoria de backend, build e integridade — 2026-08-04

## Escopo

Esta auditoria foi executada sobre uma cópia limpa da entrega de polimento visual
Fase 2. O foco foi o backend geral, contratos HTTP/IPC, autenticação, RBAC,
persistência, limites de privilégio e, com maior profundidade, a tela
**Configurações**.

A auditoria não equivale à homologação em Gateway. Operações que dependem de
kernel, systemd, nftables, interfaces reais, Unbound, Suricata, DHCP, conntrack,
APT e reboot continuam exigindo a VM alvo.

## Resultado resumido

| Área | Resultado | Observação |
|---|---|---|
| Parser e formatação Go | PASS | 83 arquivos analisados; `gofmt` limpo |
| Testes Go sem módulos externos | PASS | 9 pacotes, com detector de corrida quando aplicável |
| `go vet` dos pacotes locais | PASS | sem apontamentos |
| `go test -race ./...` | BLOQUEADO | módulos externos indisponíveis no ambiente de auditoria |
| Build dos binários Go | BLOQUEADO | mesma limitação de módulos externos |
| Contrato frontend ↔ API | PASS | 77 chamadas e 93 rotas, 88 delas API |
| RBAC de Configurações | PASS | 22 rotas verificadas |
| Contrato Manager ↔ Net-Daemon | PASS | 33 ações IPC possuem dispatcher correspondente |
| JSON HTTP/IPC estrito | PASS | tamanho limitado, campos desconhecidos e documentos extras rejeitados |
| Integridade SQLite simulada | PASS | último administrador, concorrência de login e migrações |
| Frontend TypeScript da Config | PASS | verificação direcionada offline |
| Fontes Vue/TypeScript | PASS | 89 fontes analisadas sintaticamente |
| Build Vue fresco | BLOQUEADO | registry disponível não contém os tarballs do lockfile |
| Frontend pré-compilado | PASS | runtime local, paridade e 10 chunks assíncronos |
| Scripts e unidades systemd | PASS | sintaxe e `systemd-analyze verify` |
| Sandbox do Manager | PASS | exposição 1.5, classificação `OK` |
| Sandbox do Net-Daemon | ATENÇÃO | exposição 8.5; serviço privilegiado requer endurecimento guiado pela VM |

## Defeitos encontrados e corrigidos

### Configurações — Geral

- A transição **Gateway → Host** agora desativa explicitamente o encaminhamento
  IPv4 e IPv6 e interrompe/desabilita o DHCP.
- Alterações de hostname, fuso, sysctl, forwarding, DHCP e `daemon.env` possuem
  rollback coordenado quando uma etapa falha.
- A seleção de interface Host/WAN/LAN deixou de depender da ordem aleatória de
  mapas Go.
- Mais de uma interface primária com o mesmo papel agora gera conflito claro,
  em vez de escolher silenciosamente uma delas.
- Foi removida uma linha duplicada de `net.ipv4.ip_forward` na resposta da aba
  Sistema/Kernel.

### Concorrência da Config

Operações destrutivas ou de alteração global agora são serializadas. Enquanto
uma delas está em execução, outra recebe HTTP 409:

- salvar Geral;
- iniciar, parar ou reiniciar serviços;
- manutenção;
- exportação de backup;
- importação/restauração de backup.

Isso impede colisões como restaurar o banco enquanto outro pedido executa
`VACUUM`, reiniciar serviços durante mudança de modo ou sobrepor duas mudanças
de hostname/rede.

### Usuários e autenticação

- A proteção do último administrador ativo foi movida para uma operação SQL
  atômica, eliminando a janela entre consultar e alterar.
- O instalador mantém senha inicial aleatória e remove o segredo temporário do
  arquivo de ambiente após o bootstrap.
- Foi eliminado o fallback que permitia criar `admin/admin`, mesmo em modo de
  desenvolvimento.
- O alvo `make run-manager` não usa mais JWT fixo; gera uma chave aleatória por
  execução quando uma não é fornecida.
- Conta suspensa, bloqueada, removida, perfil alterado ou senha trocada invalida
  tokens por `auth_version`.
- O primeiro acesso com senha temporária permanece restrito à troca de senha e
  encerramento de sessão.

### Serviços, manutenção e privilégio

- O Manager não executa `systemctl`, `apt-get`, `conntrack`, `unbound-control`,
  `hostnamectl`, `timedatectl` nem alterações nftables.
- Ações privilegiadas passam por socket Unix autenticado e payload JSON
  estrito para o Net-Daemon.
- A lista de serviços e ações é fechada; o frontend não pode enviar nomes de
  units ou comandos arbitrários.
- O binário Net-Daemon é instalado sem capabilities persistentes de arquivo.
- `/etc/secentral` fica `root:secentral` 0750 e o estado privilegiado fica
  `root:root` 0700.

### Backup e restauração

Foram confirmados no código e nos contratos:

- snapshot consistente do SQLite;
- AES-256-GCM;
- derivação de chave por scrypt;
- limite de upload;
- hash SHA-256 da etapa restaurada;
- `PRAGMA quick_check`;
- validação das tabelas e dos estados de usuários;
- exigência de pelo menos um administrador ativo;
- rotação de `auth_version` de todos os usuários restaurados;
- troca atômica pelo Net-Daemon e cópia local de rollback.

A interrupção real do processo durante a troca do banco ainda deve ser testada
na VM.

### Frontend da Config

- Corrigidos tipos de resposta dos serviços e estados reais do systemd.
- Corrigido o polling após a adoção de páginas assíncronas: a Config não depende
  mais da antiga classe CSS `.active`.
- A Config compilada incorporada foi corrigida e recebeu novo nome de asset para
  evitar cache do arquivo anterior.
- A versão, arquitetura, saúde, serviços e componentes continuam iniciando como
  desconhecidos e só mudam após resposta real do backend.

## Rotas e contratos verificados

- 93 rotas registradas no Manager.
- 88 rotas sob `/api/`.
- 77 chamadas de API encontradas no frontend.
- Nenhuma chamada frontend ficou sem método/caminho correspondente.
- Toda mutação administrativa exige perfil operador ou administrador, conforme
  a matriz.
- As 22 rotas da Config possuem autenticação e RBAC esperado.
- 33 ações emitidas pelo cliente IPC existem no dispatcher do Net-Daemon.

## Limitações e riscos ainda abertos

### Refresh token reutilizável

O refresh token é substituído no cookie, mas o token anterior permanece válido
até que `auth_version` seja alterado. Antes da publicação pública, recomenda-se
uma tabela de sessões com JTI hash, rotação de uso único e detecção de reuso.
Isso também permitirá revogar somente uma sessão/dispositivo, sem encerrar todas
as sessões do usuário.

### CSP e runtime legado

A política de conteúdo ainda utiliza `unsafe-inline` por causa de partes do
bootstrap/login e do runtime legado. A remoção final desse runtime deve ser
acompanhada de CSP com nonce ou hashes e sem JavaScript inline.

### Net-Daemon privilegiado

O `systemd-analyze security` classifica o Manager em 1.5 (`OK`), mas o
Net-Daemon em 8.5 (`EXPOSED`). Parte dessa exposição é inerente às operações de
rede e sistema. Ainda assim, devem ser testados na VM, de forma incremental:

- `PrivateDevices=yes`;
- `ProtectKernelModules=yes`;
- `ProtectControlGroups=yes`;
- `RestrictNamespaces=yes`;
- `RestrictSUIDSGID=yes`;
- filtros de chamadas de sistema por funcionalidade;
- separação futura do atual daemon em controladores menores.

Não é seguro ativar todas essas opções sem testar nftables, APT, systemd,
Suricata, Unbound, DHCP e restauração.

### Retenção de rollback de backup

As cópias timestampadas anteriores à restauração ainda precisam de política de
retenção e limite de espaço.

## Conclusão

Os contratos, invariantes e limites de privilégio da Config estão mais sólidos,
e foram corrigidas falhas reais de modo, concorrência, conta administrativa e
segredos de desenvolvimento. O pacote está apto para a próxima bateria na VM,
mas **ainda não deve ser classificado como pronto para produção** até passar no
build integral, nos testes Go completos e na matriz funcional Gateway.

O log consolidado dos testes executáveis offline acompanha o pacote em
`docs/reports/backend-integrity-offline-tests-2026-08-04.log`.

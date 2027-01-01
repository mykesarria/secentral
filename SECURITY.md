# Política de segurança

O SECENTRAL está em desenvolvimento (0.1.0-dev) e ainda não passou por auditoria
externa. Não o use como única proteção de uma rede em produção.

## Como relatar uma vulnerabilidade

Não abra uma issue pública. Use **Security → Report a vulnerability** no
repositório do GitHub, que cria um relato visível apenas aos mantenedores.

Inclua a versão ou o commit, o modo (Host ou Gateway), os passos para reproduzir
e o impacto. Antes de anexar logs, regras ou capturas, remova endereços públicos,
nomes de máquinas, usuários, chaves e senhas.

## Onde ficam os segredos

Nenhum segredo faz parte do repositório. O instalador os gera em cada máquina.

| Segredo | Origem e proteção |
|---|---|
| Chave de sessão (JWT) | 32 bytes aleatórios do OpenSSL, em `manager.env` (modo 0640, `root` e grupo do serviço). O Manager não inicia sem ela ou com menos de 32 caracteres. |
| Senha inicial do administrador | Aleatória e mostrada uma vez no fim da instalação. É apagada de `manager.env` depois que o painel responde; se o painel não responder, ela permanece no arquivo até ser removida. |
| Senhas de usuários | Somente o hash bcrypt (custo 12) é gravado no SQLite. |
| Chave TLS do painel | RSA 3072 criada localmente, modo 0600 e dono `root`. O certificado é autoassinado e vale 825 dias; pode ser substituído por um próprio. |
| Chave privada do WireGuard | `/etc/wireguard/secentral-wg0.conf`, modo 0600. Não é enviada ao navegador nem à auditoria. |
| Chave de um cliente VPN | Gerada no servidor e entregue uma vez, dentro da configuração do cliente, com `Cache-Control: no-store`. Trate esse arquivo como uma senha. |
| Backup de configuração | AES-256-GCM com chave derivada por scrypt da frase informada. Sem a frase, o backup não pode ser recuperado. |

## Barreiras existentes

- O Manager (API, painel e banco) roda sem privilégios nem capabilities. Somente o
  Net-Daemon é `root`, e recebe pedidos por um socket Unix com modo 0660 que
  confere as credenciais do processo cliente.
- O painel exige TLS 1.2 ou superior e usa cookies `HttpOnly` e `SameSite=Strict`,
  Content-Security-Policy e HSTS.
- A sessão expira após 15 minutos sem atividade, e falhas de login são limitadas
  por IP e por conta.
- Ações administrativas entram em uma auditoria encadeada por hash, que não grava
  o corpo das requisições.

Os detalhes estão em [Configurações: backend, API e segurança](docs/features/settings-backend.md)
e no [limite Manager / Net-Daemon](docs/architecture/manager-netdaemon.md).

## Antes de publicar alterações

```bash
make privacy-check
```

O comando examina os arquivos que o Git publicaria em busca de chaves, tokens,
arquivos de credenciais, caminhos pessoais e IPs públicos. Para incluir nomes que
só você conhece (pessoas, órgão, máquinas), liste um por linha em
`.private-terms`, que o Git ignora.

A busca reconhece padrões; não substitui a revisão do diff. Se um segredo chegar
ao histórico, troque-o: apagar o arquivo em outro commit não basta.

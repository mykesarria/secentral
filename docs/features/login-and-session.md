# Login e ciclo de sessão

## Escopo

O login é uma superfície pública mínima, servida diretamente pelo Manager em
`/`. O painel Vue permanece isolado em `/app/` e só é entregue quando o cookie
de acesso e o estado atual da conta passam pela validação do backend.

Os arquivos de produção do login são:

- `cmd/manager/web/login.html` — estrutura sem JavaScript ou estilo inline;
- `cmd/manager/web/login.css` — visual Fluent responsivo para os três temas;
- `cmd/manager/web/login-theme.js` — aplica a preferência visual antes da pintura;
- `cmd/manager/web/login.js` — formulário, acessibilidade e mensagens de sessão.
- `cmd/manager/web/secentral-logo.png` — emblema alado em formato largo, com transparência real;
- `cmd/manager/web/favicon.ico` — leitura compacta multirresolução do mesmo emblema.

No desktop, o formulário ocupa a coluna esquerda. A coluna direita é
deliberadamente limpa: mantém apenas o círculo visual e a identificação da
versão local. Textos promocionais, explicações de implementação e detalhes de
segurança não fazem parte da tela pública. Mensagens operacionais continuam
aparecendo somente quando necessárias, como expiração por inatividade ou falha
de autenticação. O formulário usa uma superfície elevada de baixo contraste e
o círculo permanece majoritariamente fora do canto inferior direito, expondo
somente parte do arco.

Somente esses assets e `/vendor/` são públicos. Arquivos desconhecidos continuam
respondendo `404`; `/dashboard` não é uma entrada alternativa.

## Política de expiração

A sessão possui duas janelas independentes:

| Controle | Duração | Finalidade |
|---|---:|---|
| access token | 15 minutos | limitar a vida de uma credencial de requisição |
| refresh token | até 7 dias | permitir rotação sem expor a credencial ao JavaScript |
| inatividade | 15 minutos | encerrar uma sessão sem interação humana |

O prazo de 15 minutos é de **inatividade**, não um logout fixo após o login. O
frontend considera como atividade cliques/toques, teclado, rolagem, foco e
navegação. Movimento passivo do ponteiro e polling de métricas não contam.

O navegador envia no máximo um heartbeat a cada 45 segundos durante atividade
real. `POST /api/auth/activity` confere, ao mesmo tempo:

1. o access token autenticado;
2. o refresh token `HttpOnly`;
3. usuário e `auth_version` iguais nos dois tokens;
4. JTI ativo e armazenado somente como SHA-256;
5. última atividade dentro da janela de 15 minutos.

O instante é persistido em `auth_refresh_sessions.last_activity`. Recarregar a
página, abrir outra aba ou manipular o relógio do navegador não remove a
verificação feita no servidor.

Quando um access token vence durante uso legítimo, o transporte HTTP realiza
uma única rotação de refresh e repete a requisição original. A Web Locks API e
um marcador local sem credenciais serializam essa rotação entre abas. Se não
houve atividade recente, a aplicação não usa o refresh para se manter viva e
retorna ao login com a explicação de expiração por inatividade.

## Rotas de autenticação

| Método | Rota | Acesso | Função |
|---|---|---|---|
| `GET` | `/` | público | login ou redirecionamento de sessão válida |
| `POST` | `/api/auth/login` | público | autenticação e criação da família de sessão |
| `POST` | `/api/auth/activity` | autenticado | heartbeat explícito de atividade humana |
| `POST` | `/api/auth/refresh` | público com refresh válido | rotação de uso único, sujeita ao idle timeout |
| `POST` | `/api/auth/logout` | público com cookies opcionais | revogação e limpeza da família de sessão |
| `GET` | `/api/settings/session` | autenticado | identidade e política da sessão atual |

Todas as requisições Web passam pela política de mesma origem. Cookies são
`HttpOnly`, `SameSite=Strict` e `Secure` quando o Manager recebe HTTPS. Tokens
brutos só podem ser solicitados por clientes de API explícitos sem cabeçalhos
de navegador.

## Validação manual

1. Entrar e permanecer sem interação por 15 minutos; o login deve reaparecer
   com a mensagem de inatividade.
2. Durante mais de 15 minutos, navegar, digitar em um formulário e clicar em
   controles; a sessão não deve interromper o trabalho.
3. Deixar uma tela apenas com polling aberto; o polling não deve manter a
   sessão viva.
4. Abrir duas abas e operar ambas por mais de 15 minutos; a rotação não deve
   revogar a família por corrida entre abas.
5. Suspender a conta ou trocar sua senha; as abas devem perder acesso mesmo com
   atividade recente.
6. Confirmar temas Moderno escuro, Moderno claro e Clássico escuro, largura
   móvel, navegação por teclado, Caps Lock e mostrar/ocultar senha.

## Contratos automatizados

- `go test ./internal/auth ./internal/api ./internal/store ./cmd/manager`;
- `python3 scripts/check-auth-panel-hardening.py`;
- `python3 scripts/generate-architecture-inventory.py --check`;
- `npm --prefix webui run typecheck`;
- `npm run test:e2e:login` — 20 cenários Playwright em desktop e celular.

A suíte Playwright usa `tests/e2e/login-server.cjs`, um servidor local isolado
que entrega exatamente os assets de produção e respostas previsíveis para as
rotas de autenticação. Ela não inicia o Manager e, portanto, não aplica
firewall, DNS, VPN ou configuração de rede no host de desenvolvimento.

Os cenários verificam:

- Moderno escuro no desktop e Moderno claro no celular, sem overflow ou erro
  de console, com o formulário à esquerda e a área visual limpa;
- CSP sem JavaScript ou CSS inline, campos acessíveis e compatíveis com
  gerenciadores de senha;
- validação, limite bcrypt de 72 bytes, mostrar/ocultar senha e `Retry-After`;
- falha genérica sem revelar se a conta existe e sem persistir a senha;
- login válido, restauração recente e recuperação quando o refresh falha;
- mensagem específica após inatividade;
- atividade humana renovando a janela durante trabalho real;
- polling de fundo incapaz de impedir o logout depois de 15 minutos ociosos.

O relatório visual pode ser aberto com `npm run test:e2e:report`. Capturas,
traces e relatórios ficam em diretórios ignorados pelo controle de versão.

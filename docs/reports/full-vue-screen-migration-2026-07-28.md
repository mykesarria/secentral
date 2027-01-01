# Promoção total das telas para Vue — 2026-07-28

## Escopo

Este patch promoveu as oito telas que ainda eram extraídas do HTML histórico:

- IDS/IPS;
- Blocklists;
- Interfaces;
- Rotas;
- DHCP;
- Configurações;
- Logs;
- Usuários.

Dashboard, Firewall, NAT, Conexões e DNS já estavam promovidas. O resultado é
de 13 telas históricas mantidas diretamente em `webui/src/features`, mais o
mockup nativo do Tetragon.

A promoção é estrutural. Ela preserva o grau de implementação de cada tela:
dados fictícios continuam identificados como mockup e funções parciais não são
documentadas como concluídas.

## Resultado de ownership

| Item | Antes | Depois |
|---|---:|---:|
| telas históricas promovidas | 5 | 13 |
| páginas em `src/generated/pages` | 8 | 0 |
| telas nativas exclusivas | 1 | 1 |
| controladores de tela no runtime clássico | 8 áreas restantes | 0 |

O runtime clássico restante possui 95 linhas e atende apenas ao shell
transitório. `DashboardApp.vue` importa as 14 telas diretamente de
`src/features`.

## Estado preservado por tela

| Tela | Ownership novo | Estado preservado |
|---|---|---|
| IDS/IPS | `features/ids-ips` | alertas vazios, serviço e rulesets simulados |
| Blocklists | `features/blocklists` | CRUD e atualização pela API real |
| Interfaces | `features/interfaces` | cartões recebidos da Dashboard |
| Rotas | `features/routes` | dados demonstrativos |
| DHCP | `features/dhcp` | leases demonstrativos |
| Configurações | `features/settings` | modo simulado, retenção pela API, informações da Dashboard |
| Logs | `features/logs` | stream demonstrativo local |
| Usuários | `features/users` | dados demonstrativos |

Rotas, DHCP, Logs e Usuários possuem
`data-feature-status="mockup"`. IDS/IPS, Blocklists, Interfaces e
Configurações possuem `data-feature-status="partial"`.

## Desacoplamento

A antiga variável global de Interfaces foi substituída pelo contrato
`secentral:dashboard-interfaces`. Informações de hostname, SO e kernel usam
`secentral:dashboard-system`. Os dois contratos ficam em
`src/shared/contracts/dashboard.ts`.

Blocklists e Configurações possuem módulos HTTP próprios. Novas notificações
compartilham `src/shared/ui/useTransientToast.ts`. Nenhuma feature promovida
depende de renderização por `innerHTML` do runtime histórico.

## Fallback

O fallback permaneceu byte a byte igual:

```text
dashboard.html
03e053e011d5e774fa49bdc1b037bb7f10a018f454d0fedbee34fa7721cf14aa

login.html
8f085543393192bf6b2357e5565f02103066825c73830ab973de03923860d5f9
```

As cópias em `cmd/manager/web` possuem os mesmos hashes.

## Validação executada

| Verificação | Resultado | Evidência |
|---|---|---|
| sincronização | PASS | 0 legadas, 13 promovidas, 1 nativa exclusiva |
| paridade | PASS | fallback, IDs, CSS, scripts, sidebar, topbar e overlays |
| `vue-tsc --noEmit` | PASS | executado por `npm run typecheck` e build |
| build Vite | PASS | 99 módulos transformados |
| `/app/` no Vite | PASS | HTTP 200 |
| `/app/connections` no Vite | PASS | HTTP 200 |
| entrada `/app/src/main.ts` | PASS | HTTP 200 |
| composição | PASS | 14 imports nativos |
| páginas geradas | PASS | diretório vazio |
| fallback | PASS | hashes preservados |
| inspeção visual em navegador | NOT RUN | deve ser repetida na VM |
| testes Go | NOT RUN | patch restrito ao frontend; Go indisponível no ambiente |

## Próxima etapa

Patches futuros devem editar as telas diretamente em `src/features`. Não há
mais uma etapa de regeneração de páginas `.vue`. O sincronizador continua
necessário para validar o fallback, gerar o shell e produzir o manifesto de
paridade.

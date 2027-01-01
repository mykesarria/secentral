# SECENTRAL — conclusão da Central de Segurança

Data: 2026-08-20

## Objetivo

Concluir o acabamento funcional da tela **Segurança / Central de Segurança** sem desmontar a separação entre os módulos operacionais existentes (Firewall, IDS/IPS, DNS e Conexões) e preservando a fronteira Host x Gateway.

## Alterações principais

- A rota pública canônica da Central de Segurança passou a ser `#/security`.
- `#/tetragon` continua aceito como alias legado e é normalizado para `#/security`, preservando a query string.
- As subguias da Central de Segurança receberam estilo próprio do SECENTRAL, com reset explícito de `button`, estados ativo/hover/focus e comportamento horizontal responsivo.
- A Visão geral deixou de aguardar a fonte mais lenta: Tetragon, Lynis, chkrootkit, Suricata, nftables e Unbound agora atualizam os respectivos cartões independentemente conforme cada consulta termina.
- A Visão geral passou a exibir achados normalizados recentes, mantendo a origem e a severidade de cada sinal e sem transformar eventos rotineiros do Tetragon em achados por conta própria.
- A área Lynis foi organizada em `Resumo`, `Achados`, `Hardening` e `Histórico`.
- A área chkrootkit foi organizada em `Resumo`, `Detecções` e `Histórico`.
- A área Tetragon passou a apresentar `Status`, `Eventos`, `Integridade`, `Políticas` e `Diagnóstico`; o Diagnóstico incorpora as ações e resultados de compatibilidade/runtime já disponíveis.
- Os assets web incorporados em `cmd/manager/web/app/assets/` foram sincronizados com as mudanças de frontend para que o pacote funcione sem depender de um rebuild externo durante esta entrega.
- Os verificadores históricos que ainda presumiam nomes de chunks Vite com hash foram atualizados para aceitar os nomes determinísticos presentes neste pacote, mantendo o requisito de unicidade do asset.
- A documentação de frontend, Tetragon e Segurança foi atualizada para refletir a rota canônica e a hierarquia final.

## Backend e fronteira de privilégio

Nenhum executor arbitrário foi introduzido. O pacote já continha a integração tipada para Tetragon, Lynis e chkrootkit e a camada normalizada de achados/correlações. Esta entrega preserva o modelo existente em que scanners privilegiados são executados pelo Net-Daemon e a UI apenas consome APIs tipadas.

Tetragon, Lynis e chkrootkit continuam descrevendo o próprio appliance SECENTRAL. No modo Gateway, isso não é apresentado como inspeção dos clientes da LAN; os sinais de tráfego encaminhado continuam vindo das fontes de rede (Suricata, nftables, DNS e conexões).

## Validações executadas

- `make check-contracts`: PASS.
- `make docs-check`: PASS.
- Security Center S1 a S7: PASS.
- `node webui/tools/behavior/check-functional-contracts.mjs`: 19/19 PASS.
- `node --check` nos chunks incorporados alterados (`index.js`, `SecurityView.js`, `TetragonView.js`): PASS.
- Verificação sintática das unidades TypeScript/Vue alteradas com o compilador TypeScript disponível no ambiente: PASS.

## Limitações do ambiente de validação

- Os testes funcionais com navegador não puderam iniciar porque o Chromium disponível neste ambiente é bloqueado por política organizacional para `127.0.0.1`/localhost. Isso impede a execução E2E aqui; não é um resultado de falha da aplicação.
- `go test ./...` não pôde ser executado porque o `go.mod` exige o toolchain Go 1.25 e o ambiente não possui acesso à Internet para baixá-lo. A suíte estática de contratos/backend passou integralmente.
- Um rebuild Vite completo também não foi possível porque `node_modules` não faz parte do pacote e o ambiente está sem acesso à Internet. Por isso, os assets incorporados afetados foram sincronizados diretamente e tiveram a sintaxe validada.

## Próxima validação recomendada em hardware/VM de projeto

Executar o pacote em Host e Gateway reais e confirmar: navegação `#/security`, atualização progressiva das seis fontes, auditoria Lynis, verificação chkrootkit, diagnóstico Tetragon, achados/correlações e ausência de regressões nas telas operacionais. A estabilização física do Gateway deve continuar sendo tratada separadamente das mudanças de UI, especialmente para itens que ainda dependam de reteste físico.

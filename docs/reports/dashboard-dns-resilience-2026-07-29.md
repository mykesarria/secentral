# Dashboard, DNS e resiliência de blocklists — 2026-07-29

## Escopo

Patch incremental sobre a base visual da versão 14. O `dashboard.html`
continua disponível sem alterações como fallback explícito em `/dashboard`.

### Entrada da interface

- `/app/` passa a ser a interface autenticada principal.
- O login e o acesso autenticado à raiz encaminham para `/app/`.
- `/dashboard` permanece como rota de recuperação e comparação.

### Dashboard

- As legendas dos gráficos voltaram a usar cores distintas:
  leitura azul, escrita laranja, download azul, upload verde-água,
  bloqueados vermelho e permitidos verde.
- Os indicadores dos serviços agora distinguem:
  verde para ativo, vermelho para inativo e cinza para estado ainda
  desconhecido.
- O gráfico de I/O deixou de alimentar o próprio cálculo de altura do
  Chart.js e acompanha a altura real da linha de Informações do Sistema.
- O espaçamento interno da lista de serviços foi reduzido para manter o card
  alinhado com os cards vizinhos.
- O estado forçado de verificação de updates voltou a animar o anel e o
  indicador do botão.

### DNS

- A inclusão de blocklist personalizada agora exige um nome escolhido pelo
  usuário e um endereço HTTPS.
- Os campos de nome e endereço usam os mesmos controles visuais do projeto,
  sem a aparência nativa específica de `input[type=url]`.
- Atualizações de blocklists são serializadas na interface para impedir
  múltiplas reconstruções simultâneas da mesma política agregada.
- Erros retornados pelo daemon permanecem visíveis no painel e informam que a
  política anterior foi preservada.
- Avisos de fallback para cache também permanecem visíveis.

### Backend de blocklists

- Downloads transitórios recebem até três tentativas.
- Cada fonte validada mantém uma cópia local de último estado válido.
- Se uma fonte temporariamente falhar, a cópia válida pode participar da
  reconstrução da política, acompanhada de aviso.
- Se uma fonte falhar e ainda não existir cache válido, a transação continua
  falhando de modo seguro e mantém a RPZ anterior.
- Resultados obtidos do cache não atualizam o horário de último download no
  banco.
- Respostas e logs agora preservam os avisos e identificam fontes servidas
  pelo cache.

O aviso `content.js` sobre `entryTypes: longtask` é emitido por uma extensão
do navegador e não pelo código do SECENTRAL.

## Validação executada

- `npm run build`: **PASS**
  - sincronização/paridade: 13 telas Vue nativas e 1 tela nativa adicional;
  - `vue-tsc --noEmit`: **PASS**;
  - Vite: **PASS**.
- Bundle produzido:
  - `index-BcKprO8Z.js`;
  - `index-qUDYelTj.css`.
- `bash -n installer/install.sh`: **PASS**.
- `bash -n scripts/verify.sh`: **PASS**.
- sintaxe dos scripts de sincronização/paridade: **PASS**.
- invariantes estáticos de rota, cache, estados, cores e animação: **PASS**.
- paridade entre `webui/legacy/dashboard.html` e
  `cmd/manager/web/dashboard.html`: **PASS**.

## Validação pendente na VM

- `go test ./...` e `gofmt -l cmd internal`: **NÃO EXECUTADOS** neste
  ambiente, que não possui o toolchain Go. O instalador da VM executa esses
  testes usando o toolchain privado antes de instalar os binários.
- Inspeção visual em navegador real: **PENDENTE**, porque não há Chromium
  instalado no ambiente de empacotamento.

Na VM, validar especialmente:

1. entrada pela raiz após login em `/app/`;
2. proporção das duas primeiras linhas do Dashboard;
3. cores das legendas e dos estados de serviço;
4. rotação do anel ao clicar em **Verificar agora**;
5. cadastro de lista com nome e URL;
6. atualização de listas e a mensagem detalhada caso alguma fonte falhe.

# SECENTRAL R12.5 — correções de build e do verificador funcional

Data: 2026-08-07
Base: R12.4 frontend functional verifier

## Motivo

A validação em VM da R12.4 encontrou quatro pontos distintos:

1. `internal/api/connections.go` não compilava por usar `entry.Domain` no lado esquerdo de uma declaração curta (`:=`);
2. o salvamento da Config não possuía trava síncrona contra dois cliques no mesmo ciclo, permitindo dois `PUT /api/settings/general`;
3. os assets pré-compilados entregues com a R12.4 não refletiam os campos `checked_at/refreshed/stale/warning` que já existiam no código-fonte do Dashboard;
4. `check-connections-identity.mjs` procurava nomes de funções dentro de JavaScript minificado e falhava após um build Vite legítimo que renomeava esses símbolos.

A ausência de Chromium/Chrome é uma dependência de ambiente da etapa real de navegador, não uma falha do SECENTRAL.

## Correções de produção

### Build Go

Em `internal/api/connections.go`, o histórico agora usa uma variável local válida e atribui o resultado ao campo da estrutura em seguida:

```go
domain, identity := splitStoredConnectionName(...)
entry.Domain = domain
```

Não houve mudança de rota, SQL, formato de resposta ou política de identidade.

### Config — concorrência do botão Salvar

`saveGeneralConfig()` agora começa com:

```ts
if (saving.value) return
```

Isso bloqueia a segunda chamada mesmo quando dois eventos de clique chegam antes da próxima atualização do DOM. O estado visual `disabled` continua existindo como segunda barreira.

### Dashboard — assets entregues

O código-fonte já normalizava `checked_at`, `refreshed`, `stale` e `warning`. Os assets pré-compilados da entrega foram sincronizados com esse comportamento para que um `make build`/build do Manager sem um build Vue imediatamente anterior não incorpore o bundle antigo.

Os assets alterados receberam novos nomes imutáveis R12.5 e `index.html`/grafo de dependências foram atualizados. Um build Vue limpo na VM poderá gerar nomes Vite diferentes; isso é esperado.

## Correções do verificador

### Identidade de Conexões

O verificador não extrai mais uma função minificada pelo nome. Agora:

- executa diretamente `connections.utils.ts` com o type stripping do Node para validar o comportamento real do normalizador;
- verifica separadamente marcadores semânticos no chunk compilado;
- o teste real em Chromium continua validando o comportamento do bundle quando há um navegador utilizável.

### Browser fixture

O fixture deixou de depender de `file://` e passou a usar um servidor HTTP local efêmero. Também existe uma sondagem prévia: Chromium instalado porém bloqueado por política é tratado como indisponível na suíte opcional e como erro acionável na suíte obrigatória.

### Alvos Make

`make test-frontend-behavior` e `make test-frontend-behavior-optional` agora executam um build frontend limpo antes da suíte, eliminando falsos erros causados por assets antigos dentro da árvore de fontes.

## Preservação

A R12.5 mantém as 88 rotas backend, 83 APIs, 71 chamadas frontend, 35 ações IPC, SQL e os contratos preservados da R11. A exceção frontend aprovada inclui somente a trava de concorrência da Config, além das mudanças de identidade já aprovadas na R12.3. Assets gerados podem mudar após build limpo.

## Validação local executada

Passaram neste ambiente:

- 88 rotas backend / 83 APIs;
- 71 chamadas frontend correspondentes;
- Settings/RBAC e 14 contratos frontend de Config;
- 35 ações IPC;
- integridade de Unbound, Suricata, DHCP, Config, Conexões e hostname;
- preservação de API, IPC, SQL e frontend aprovado;
- layout de fontes e inventário de arquitetura;
- grafo completo de assets;
- 13/13 contratos funcionais do frontend;
- comportamento do normalizador de identidade executado diretamente da fonte;
- contrato semântico do chunk compilado de Conexões;
- `gofmt` sem pendências;
- parsing sintático de 112 arquivos Go;
- sintaxe dos JavaScript implantados;
- sintaxe shell.

A etapa Chromium ficou indisponível neste ambiente porque o navegador instalado é administrado por política e bloqueia navegação local. A suíte opcional detecta isso e faz `SKIP` corretamente.

Não foram executados localmente com o toolchain exigido: `go test -race ./...`, `go vet ./...` e compilação final com Go 1.25+; devem ser confirmados na VM, que já possui Go 1.26.5.

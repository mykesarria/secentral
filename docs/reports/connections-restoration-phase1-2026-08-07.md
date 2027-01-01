# SECENTRAL — restauração da tela Conexões (fase 1)

Data: 2026-08-07

## Objetivo

Restaurar a leitura operacional da tela **Conexões** usando a versão BASE como
referência de organização, sem descartar as melhorias legítimas introduzidas
posteriormente no backend.

Contrato funcional definido para esta fase:

- **Destino remoto** contém somente endpoint de rede: IPv4/IPv6 e porta;
- DNS, hostname e demais informações textuais de identidade não podem ocupar a
  coluna Destino remoto;
- **Identidade / serviço** concentra a identidade textual: domínio DNS real
  quando conhecido, hostname remoto como fallback e identificação do serviço;
- domínio DNS tem precedência sobre hostname/PTR na tabela principal;
- PTR/hostname continua disponível para diagnóstico, Detalhes e CSV;
- o histórico não pode ser reinterpretado usando a identidade atual de um IP;
- filtros e agregações de domínio não podem considerar PTR/DHCP como domínio.

## Evidência dos CSVs fornecidos

O CSV BASE possui 179 registros e 23 colunas. O CSV da linha problemática possui
229 registros e 32 colunas. Na amostra problemática, 183/229 registros possuem
`RemoteHost`; todos esses valores vieram de `ptr` com confiança `low`. Em 43
registros havia simultaneamente `RemoteHost` e um `Domain` real. Exemplos
incluíam PTR de infraestrutura (`*.googleusercontent.com`, `*.amazonaws.com`)
ao mesmo tempo em que o domínio observado por dnstap identificava o serviço
real acessado.

Essa evidência confirma que PTR/hostname é diagnóstico de identidade do host e
não deve substituir nem competir visualmente com o endpoint IP ou com um domínio
DNS de maior qualidade.

## Correções aplicadas

### Frontend / tabela

- títulos restaurados para `Destino remoto` e `Identidade / serviço`;
- `Destino remoto` renderiza exclusivamente `remote_ip` + `remote_port`;
- IPv6 com porta usa a forma não ambígua `[IPv6]:porta`;
- hostname local deixou de ser repetido em todas as linhas da tabela;
- `Identidade / serviço` usa domínio DNS primeiro e hostname remoto somente
  quando não existe domínio;
- confiança e origem exibidas correspondem à identidade efetivamente mostrada;
- serviço e origem permanecem agrupados na coluna de identidade;
- ordenação por destino volta a ordenar por `remote_ip`, e não por hostname;
- paginação BASE, polling, filtros, gráficos, rolagem vertical da página e
  rolagem horizontal local da tabela foram preservados.

### CSV

As primeiras 23 colunas voltaram à ordem do contrato BASE:

`Mode, Direction, Protocol, ClientIP, ClientPort, RemoteIP, RemotePort,
ServicePort, Domain, DNSAliases, DNSQueryType, DNSSource, DNSConfidence,
PolicyStatus, PolicySource, PolicyName, Service, State, NAT, BytesUp, BytesDn,
FirstSeen, LastSeen`.

Os diagnósticos novos foram preservados, mas anexados depois de `LastSeen`:
`RemoteHost`, origem/confiança/timestamp do hostname, `LocalHost`,
`DNSObservedAt` e dados de processo.

### Histórico e domínio

- `GetHistory` não consulta mais a identidade **atual** do mesmo IP para rotular
  uma conexão antiga;
- o hostname persistido no momento da observação é preservado;
- fontes de identidade de host (`ptr`, `dhcp`, `manual`, reservas, inventário,
  mDNS/LLMNR/NetBIOS etc.) são separadas de domínio DNS no SQL;
- `DomainOnly` exclui essas fontes;
- `AggregateTopConnections` não apresenta hostname PTR/DHCP como domínio.

### Robustez da identidade

- refresh parcial de DHCP/inventário preserva identidades last-known-good ainda
  válidas, em vez de apagar o cache inteiro por uma falha parcial;
- identidades expiradas continuam sendo descartadas;
- PTR recebeu limite global de 16 resoluções concorrentes;
- atribuição de processo via `/proc` passou de cache de 2s para 10s, evitando
  uma varredura praticamente a cada polling de 3s da tela.

### Proteções contra regressão

Os verificadores agora rejeitam explicitamente:

- retorno dos títulos `Dispositivo remoto` / `Domínio / serviço`;
- hostname misturado ao endpoint remoto;
- reinterpretação de histórico pelo hostname atual do IP;
- PTR/DHCP tratado como domínio em filtro/agregação;
- quebra da ordem BASE do CSV;
- cache de processo curto demais para o polling atual;
- PTR sem limite global de concorrência.

Foi criado também um contrato de escopo que compara esta árvore com o pacote
corrente fornecido antes da correção. Arquivos fora do escopo da fase Conexões
permanecem fixados.

## Testes de regressão adicionados

- histórico preserva hostname observado mesmo se o mesmo IP agora estiver
  associado a outro hostname;
- agregações não classificam hostname PTR/DHCP como domínio;
- refresh parcial de identidade preserva last-known-good e descarta entradas
  expiradas.

## Validações executadas neste ambiente

Passaram:

- `make check-contracts`;
- `make docs-check`;
- verificador de escopo da fase Conexões;
- contratos comportamentais do frontend (13/13);
- normalização de identidade hostname/domínio;
- grafo de assets embutidos;
- sintaxe do bundle JavaScript embutido;
- sintaxe TypeScript das partes modificadas;
- parser Go em todos os arquivos Go modificados;
- `gofmt` nos arquivos Go modificados.

Limitações do ambiente:

- a árvore requer Go >= 1.25, mas este ambiente possui Go 1.23.2; portanto a
  suíte `go test`/race/vet completa deve ser executada na VM de validação;
- `node_modules` não acompanha o pacote e não há acesso externo para `npm ci`,
  então não foi possível fazer um Vite build limpo aqui. O chunk de Conexões
  já embutido no Manager foi sincronizado manualmente com o fonte e validado
  por `node --check`, asset graph e contratos comportamentais. Em uma máquina
  com as dependências, um build Vite limpo deve ser executado como validação
  final e regenerará o mesmo comportamento a partir do Vue/TypeScript corrigido.

## Próximas fases acordadas

1. validar Conexões em VM com tráfego real;
2. revisar DNS, Suricata, Firewall e demais fluxos funcionais;
3. restaurar o tema BASE puro como tema `Padrão`, preservando somente melhorias
   úteis como banners/status reais de serviços;
4. manter Config e executar correções/verificações necessárias;
5. preservar IPC/hardening e outras melhorias legítimas, corrigindo regressões;
6. realizar demais verificações de integridade e operação.

# Auditoria e observabilidade

A rota visual `logs` permanece estável por compatibilidade, mas o módulo é
apresentado como **Auditoria**. Ele combina três fontes reais sem inserir dados
de demonstração:

- a tabela SQLite `settings_audit`, que preserva ator, IP, ação semântica, alvo,
  resultado, correlação e detalhes sanitizados das operações administrativas;
- o journal dos serviços gerenciados, lido pelo Net-Daemon com uma allowlist de
  unidades e limites estritos de período e quantidade;
- o estado operacional atual de nftables, Unbound, Suricata, Manager,
  Net-Daemon e DHCP.

## Contrato HTTP

`GET /api/audit/overview` aceita os parâmetros `source`, `service`, `level`,
`minutes`, `limit` e `q`. A resposta contém `events`, `services`, `summary` e o
estado independente de cada fonte em `sources`.

Cada evento do painel inclui `requestId`, `outcome` (`success`, `denied` ou
`failure`) e `integrity`. O objeto `integrity` no topo informa quantos registros
encadeados foram verificados e o primeiro ID divergente, quando houver.

Uma fonte indisponível não invalida as demais. A interface mostra o motivo da
degradação e continua apresentando os dados que puderam ser confirmados.

## Fronteira privilegiada

O Manager não executa `journalctl`. Ele solicita `get_audit_journal` pelo socket
IPC autenticado. O Net-Daemon resolve identificadores simbólicos para uma lista
fixa de unidades systemd, limita a consulta a 500 registros e expõe apenas
timestamp, prioridade, unidade, PID e mensagem. Ambiente, linha de comando e
demais campos brutos do journal não atravessam o contrato.

## Rastreabilidade semântica

As mutações autenticadas recebem um identificador aleatório de correlação e são
classificadas antes de chegar ao armazenamento. A trilha diferencia, entre
outras operações:

- criação, edição, ativação, desativação, remoção e aplicação de regras de
  Firewall e NAT;
- bloqueio ou permissão manual de domínio, alteração do upstream, manutenção de
  blocklists e resultado das atualizações DNS;
- configuração, fontes e atualização de assinaturas do Suricata;
- interfaces, VLANs, rotas, gateways, DHCP, reservas e identidade de
  dispositivos;
- login aceito ou rejeitado, renovação, encerramento de sessão, usuários,
  serviços, manutenção, backup e configurações gerais.

Firewall e NAT registram resumos de `before` e `after`; outras operações
persistem o objeto estável afetado, valores solicitados e contagens de resultado
quando esses dados existem. Falhas de validação, autorização ou execução também
permanecem visíveis com o status HTTP e o resultado correspondente.

O capturador usa listas positivas de campos por operação. Senhas, hashes,
tokens, segredos, credenciais, cookies, cabeçalhos de autorização e corpos HTTP
brutos nunca entram em `settings_audit`. Strings, coleções e profundidade também
são limitadas antes da persistência.

## Integridade da trilha

Novos registros formam uma cadeia SHA-256: cada hash inclui o hash anterior,
timestamp, correlação, ator, ação, alvo, origem, resultado e detalhes
serializados. A API recalcula a cadeia e a interface exibe um alerta explícito
se houver divergência. A retenção pode remover somente um prefixo antigo; o
primeiro evento preservado funciona como âncora desse prefixo expirado.

Essa verificação detecta alteração e remoção no interior da cadeia mantida, mas
não é uma assinatura externa nem protege contra substituição ou exclusão total
do banco por um invasor com controle do host. Para esse nível de prova, a
evolução recomendada é exportar âncoras assinadas para um coletor remoto.

## Comportamento da interface

- atualização automática a cada oito segundos, pausável e cancelada ao sair da
  tela;
- filtros consultados no backend, busca textual e recortes de uma hora a sete
  dias;
- linha do tempo em ordem decrescente, detalhes estruturados expansíveis e
  exportação CSV do recorte atual;
- indicadores de erros, avisos, ações do painel e serviços ativos;
- estado da cadeia de integridade e hash individual nos detalhes exportáveis;
- estados de carregamento, vazio e indisponibilidade explícitos.

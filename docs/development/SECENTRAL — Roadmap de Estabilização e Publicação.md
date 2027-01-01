# SECENTRAL — Roadmap de Estabilização e Publicação

## 1. Objetivo

Este documento define o caminho para levar o **SeCentral** do atual estágio de desenvolvimento avançado até uma **versão estável, testada e publicável**.

A prioridade desta etapa não é ampliar indefinidamente o produto, mas:

1. concluir os módulos que ainda pertencem ao escopo da versão;
2. corrigir inconsistências funcionais e visuais;
3. otimizar o sistema;
4. reforçar sua segurança;
5. estabilizar instalação, execução e atualização;
6. validar o funcionamento em ambientes reais;
7. publicar uma versão confiável.

A partir do início deste roadmap, qualquer funcionalidade nova que não seja necessária para a estabilidade da versão deverá ser encaminhada para o **backlog pós-release**.

---

# 2. Princípio central: congelamento de escopo

O SeCentral entra agora em uma fase de **Feature Completion → Stabilization → Release**.

O escopo funcional que ainda poderá receber desenvolvimento relevante antes da publicação fica limitado principalmente a:

- conclusão da tela e dos módulos de **Segurança**;
- Tetragon;
- Lynis;
- chkrootkit;
- implementação do módulo **VPN**;
- correção de funções já existentes que estejam incompletas, simuladas ou apenas visuais;
- correções necessárias para funcionamento correto dos modos suportados pelo SeCentral.

Depois disso:

> **nenhum novo módulo deverá entrar nesta versão.**

Novas ideias deverão ser registradas para versões posteriores.

### Exceções ao congelamento

Uma alteração poderá furar o congelamento somente quando resolver:

- vulnerabilidade de segurança;
- risco de perda ou corrupção de dados;
- falha de instalação ou atualização;
- regressão crítica;
- quebra de funcionalidade principal;
- possibilidade de bloqueio de acesso ao próprio SeCentral;
- problema que impeça a operação normal do Host ou Gateway.

---

# 3. Visão geral do caminho para a versão estável

```text
[0] Baseline e congelamento do escopo
             ↓
[1] Conclusão funcional
    Segurança + VPN
             ↓
[2] Polimento e correções
    UI + UX + funções + bugs
             ↓
[3] Otimização
    Backend + frontend + serviços
             ↓
[4] Hardening de segurança
    Sistema + API + serviços + privilégios
             ↓
[5] Segundo polimento e Release Candidate
             ↓
[6] Validação em ambiente real
             ↓
[7] Release estável/publicável
```

Cada etapa possui um **Gate de saída**. A etapa seguinte somente deverá ser considerada iniciada quando as condições principais da anterior estiverem satisfeitas.

---

# 4. ETAPA 0 — Baseline e congelamento do escopo

## Objetivo

Criar um ponto de referência confiável antes das últimas mudanças estruturais.

## Ações

- congelar a lista de funcionalidades previstas para a release;
- criar uma lista única de bugs conhecidos;
- classificar pendências por criticidade;
- registrar comportamento esperado das principais telas;
- registrar serviços atualmente utilizados;
- consolidar configurações suportadas;
- verificar o estado atual dos modos Host e Gateway;
- definir uma matriz mínima de regressão;
- manter um build conhecido como baseline;
- garantir que o código atual esteja versionado e recuperável;
- separar claramente:
  - bug;
  - melhoria;
  - nova funcionalidade;
  - ideia futura.

## Classificação recomendada de bugs

### P0 — Bloqueador

Exemplos:

- vulnerabilidade grave;
- perda de dados;
- sistema não instala;
- daemon não inicia;
- firewall provoca lockout;
- função principal deixa o sistema inutilizável.

Correção obrigatória antes de qualquer release.

### P1 — Crítico

Exemplos:

- módulo importante não funciona;
- regressão de Host ou Gateway;
- VPN não restabelece corretamente;
- módulo de Segurança retorna estado falso;
- função da UI executa operação incorreta.

Correção obrigatória antes do Release Candidate.

### P2 — Moderado

Exemplos:

- comportamento inconsistente;
- informação incorreta sem comprometer o sistema;
- falhas de UX;
- problemas de responsividade;
- filtros ou paginação defeituosos.

Deve preferencialmente ser corrigido antes da versão estável.

### P3 — Cosmético

Exemplos:

- espaçamento;
- alinhamento;
- animação;
- pequenos detalhes visuais.

Pode entrar no polimento final ou no backlog quando não prejudicar a compreensão.

---

# 5. ETAPA 1 — Conclusão funcional

Esta deverá ser a **última etapa de implementação de funcionalidades relevantes** da versão.

Ao final dela, o SeCentral deverá atingir o estado:

> **FEATURE COMPLETE**

---

# 5.1. Segurança — Tetragon

O módulo não deverá ser apenas uma interface para o serviço. Ele deverá integrar o Tetragon ao modelo operacional do SeCentral.

## Implementar e validar

- detecção da instalação;
- detecção da versão;
- detecção de compatibilidade do ambiente;
- estado real do serviço;
- iniciar/parar/reiniciar quando aplicável;
- identificação clara de falhas;
- leitura e tratamento de eventos;
- filtros;
- pesquisa;
- visualização compreensível dos eventos;
- tratamento de eventos em grande volume;
- configuração das funcionalidades suportadas;
- persistência das configurações;
- auditoria das alterações;
- comportamento após reboot;
- tratamento de ausência ou incompatibilidade do Tetragon;
- mensagens claras quando determinado recurso depender do kernel ou de outra capacidade ausente.

O painel nunca deverá apresentar como ativo algo que o backend não conseguiu efetivamente ativar.

---

# 5.2. Segurança — Lynis

Objetivo: transformar o Lynis em uma ferramenta de auditoria integrada ao SeCentral.

## Implementar e validar

- iniciar auditoria;
- acompanhar execução;
- apresentar progresso quando disponível;
- tratar erro e interrupção;
- interpretar corretamente os resultados;
- apresentar score quando fornecido;
- organizar:
  - warnings;
  - suggestions;
  - findings;
  - informações relevantes;
- permitir análise do relatório completo;
- armazenar histórico de auditorias;
- mostrar data e resultado da última execução;
- diferenciar recomendação de vulnerabilidade;
- evitar transformar automaticamente recomendações do Lynis em alterações destrutivas no sistema.

O objetivo do módulo deve ser **informar, orientar e permitir ação consciente**, e não modificar o sistema silenciosamente.

---

# 5.3. Segurança — chkrootkit

## Implementar e validar

- detecção da instalação;
- execução controlada da análise;
- progresso/estado;
- captura confiável da saída;
- interpretação dos resultados;
- identificação de alertas;
- tratamento adequado de possíveis falsos positivos;
- histórico;
- detalhes técnicos disponíveis ao operador;
- diferenciação clara entre:
  - OK;
  - suspeito;
  - erro;
  - não analisado;
- auditoria da execução.

Nenhum resultado deverá ser apresentado como comprometimento confirmado apenas porque uma string de alerta foi encontrada.

---

# 5.4. Padronização dos módulos de Segurança

Tetragon, Lynis e chkrootkit deverão compartilhar um padrão comum.

Cada módulo deverá possuir, quando aplicável:

- estado;
- versão;
- disponibilidade;
- última execução;
- último resultado;
- ação principal;
- logs/detalhes;
- configurações;
- histórico;
- mensagens de erro;
- ajuda contextual;
- auditoria.

Também deverão ser eliminados controles puramente decorativos.

> Se um botão existe, ele deve possuir função real ou ser removido da interface até que a função exista.

---

# 5.5. Módulo VPN

O módulo VPN será a outra implementação funcional relevante antes do congelamento definitivo.

> **Estado em 2026-08-27:** o núcleo WireGuard-first, o acesso remoto e o
> site-to-site roteado foram concluídos e validados funcionalmente para o Gate 1,
> incluindo provisionamento aleatório de cliente com entrega privada única,
> endpoint público, seleção de LAN/VLAN por par, Internet opcional pelo NAT do
> Gateway, redes de filial com regras nftables simétricas e transacionais,
> diagnóstico guiado, rollback, boot, RBAC, auditoria e interface Fluent.
> Correções específicas encontradas nas próximas rodadas passam a integrar a
> Etapa 2, classificadas por severidade, sem reabrir a implementação funcional.
> OpenVPN, IPsec, múltiplos túneis e extensão L2 permanecem fora deste Gate.

## Escopo mínimo

### Gerenciamento

- detectar backend/protocolo disponível;
- ativar/desativar;
- iniciar/parar;
- consultar estado real;
- persistir configuração;
- recuperar estado depois de reboot.

### Configuração

- interface;
- endereço;
- redes permitidas;
- rotas;
- endpoint;
- DNS relacionado à VPN, quando aplicável;
- parâmetros específicos do backend utilizado.

### Estado operacional

Apresentar, quando tecnicamente disponível:

- conectado/desconectado;
- endpoint;
- último handshake;
- tráfego transmitido;
- tráfego recebido;
- erros;
- interface utilizada;
- rotas aplicadas.

### Segurança de credenciais

Chaves e segredos:

- nunca deverão aparecer integralmente em logs;
- não deverão ser enviados desnecessariamente ao frontend;
- deverão possuir permissões restritivas;
- não deverão entrar em exportações de diagnóstico sem sanitização.

### Integração com firewall

Alterações de VPN que dependam de firewall deverão ser:

1. validadas;
2. aplicadas de maneira transacional sempre que possível;
3. verificadas;
4. revertidas em caso de falha.

O módulo VPN não deverá criar uma situação em que o operador perca inadvertidamente o acesso ao próprio SeCentral.

### Auditoria

Registrar:

- criação;
- alteração;
- ativação;
- desativação;
- conexão;
- desconexão;
- mudança de configuração;
- falhas relevantes.

---

# GATE 1 — FEATURE COMPLETE

> **APROVADO EM 2026-08-27 — FEATURE COMPLETE.**
>
> A validação funcional do operador confirmou a Central de Segurança e o módulo
> VPN como operacionais. A regressão automatizada cumulativa também permaneceu
> verde. Ajustes pontuais desses componentes passam a ser tratados na Etapa 2
> como P0–P3; somente uma regressão que invalide a função principal poderá
> reabrir este Gate.

Esta etapa estará concluída quando:

- Tetragon estiver funcional;
- Lynis estiver funcional;
- chkrootkit estiver funcional;
- VPN estiver funcional;
- funções existentes prometidas pela UI não estiverem apenas simuladas;
- não houver módulo planejado para esta versão ainda aguardando implementação;
- regressões críticas introduzidas durante essas implementações estiverem resolvidas.

A partir deste ponto:

> **NOVAS FUNCIONALIDADES = BACKLOG.**

---

# 6. ETAPA 2 — Polimento funcional e visual

> **EM ANDAMENTO DESDE 2026-08-27**, após a aprovação do Gate 1.

Agora o foco deixa de ser **construir** e passa a ser **refinar**.

Esta etapa deve percorrer sistematicamente toda a Web UI.

## Ordem de revisão tela por tela

| Ordem | Tela/módulo | Estado |
|---:|---|---|
| 1 | Login, autenticação e ciclo de sessão | implementado; Playwright 20/20; validação final em VM pendente |
| 2 | Dashboard | pendente |
| 3 | Firewall | pendente |
| 4 | NAT | pendente |
| 5 | Conexões | pendente |
| 6 | DNS | pendente |
| 7 | IDS/IPS | pendente |
| 8 | Segurança | pendente de polimento pontual |
| 9 | VPN | pendente de polimento pontual |
| 10 | Rede | pendente |
| 11 | Configurações e usuários | pendente |
| 12 | Auditoria | pendente |

A revisão deve fechar uma linha antes de iniciar a seguinte. Correções P0/P1
podem interromper a ordem quando afetarem a operação ou a segurança.

## Para cada tela verificar

### Funcionalidade

- todos os botões;
- toggles;
- menus;
- filtros;
- pesquisa;
- paginação;
- ordenação;
- exportações;
- formulários;
- ações de confirmação;
- ações destrutivas;
- atualização dos dados;
- estados vazios;
- estados de erro;
- estados de carregamento;
- permissões;
- feedback depois de ações.

### Visual

- alinhamento;
- espaçamento;
- tipografia;
- hierarquia;
- contraste;
- cards;
- bordas;
- botões;
- tags;
- tabelas;
- gráficos;
- tooltips;
- dropdowns;
- modais;
- scroll;
- responsividade;
- tema claro;
- tema escuro;
- consistência entre módulos.

### Estados que deverão ser previstos

Toda operação relevante deverá possuir comportamento adequado para:

```text
loading
success
empty
warning
error
disabled
permission denied
service unavailable
```

---

# 6.1. Eliminação de funcionalidades falsas

Realizar uma auditoria especial procurando:

- botão sem handler;
- toggle apenas visual;
- configuração salva somente no frontend;
- status mockado;
- valor hardcoded;
- card que nunca atualiza;
- ação sem confirmação;
- API existente que a UI não utiliza;
- UI existente sem backend correspondente.

Nada disso deverá permanecer silenciosamente em uma versão estável.

---

# 6.2. Consistência entre frontend e backend

Para cada informação operacional:

```text
UI
 ↓
API
 ↓
Manager/Daemon
 ↓
Serviço/Sistema operacional
```

deverá existir uma cadeia verificável.

A interface não deverá presumir que a ação foi executada somente porque a chamada HTTP retornou.

Quando aplicável, o backend deverá **verificar o estado resultante da operação**.

---

# GATE 2 — PRODUCT POLISHED

A etapa estará concluída quando:

- não houver P0 conhecido;
- P1 estiverem resolvidos;
- principais P2 estiverem resolvidos;
- as telas principais estiverem visualmente consistentes;
- nenhuma função crítica estiver apenas representada visualmente;
- não houver erros recorrentes no console;
- erros do backend forem apresentados adequadamente pela UI;
- operações críticas possuírem feedback confiável.

---

# 7. ETAPA 3 — Otimização

Somente depois da estabilidade funcional deve começar uma otimização abrangente.

> Primeiro medir. Depois otimizar.

---

# 7.1. Criar baseline

Registrar pelo menos:

- RAM do Manager;
- CPU em idle;
- CPU sob atividade;
- tempo de inicialização;
- tempo de abertura das principais telas;
- latência das APIs;
- volume de logs;
- crescimento de arquivos;
- utilização de disco;
- processamento de eventos;
- impacto dos módulos de segurança;
- impacto de IDS/IPS;
- impacto da VPN.

---

# 7.2. Backend

Revisar:

- loops;
- polling;
- threads/tasks;
- chamadas externas;
- subprocessos;
- timeouts;
- locks;
- filas;
- cache;
- consultas repetidas;
- parsing de grandes arquivos;
- processamento de logs;
- serialização;
- estruturas mantidas em memória;
- chamadas duplicadas ao sistema operacional.

Eliminar processos que executem continuamente quando poderiam trabalhar sob demanda ou por evento.

---

# 7.3. Frontend

Avaliar:

- chamadas duplicadas à API;
- polling excessivo;
- componentes rerenderizando sem necessidade;
- tabelas extensas;
- gráficos;
- histórico de eventos;
- filtros;
- paginação;
- lazy loading;
- atualização parcial dos dados.

O painel deverá permanecer responsivo mesmo quando existirem muitos eventos e conexões.

---

# 7.4. Logs

Definir:

- níveis corretos;
- rotação;
- retenção;
- limites;
- compactação;
- sanitização;
- tratamento de logs volumosos.

Evitar:

- spam periódico;
- informações duplicadas;
- chaves;
- tokens;
- credenciais;
- conteúdo sensível desnecessário.

---

# GATE 3 — PERFORMANCE BASELINE

A etapa estará concluída quando:

- gargalos relevantes tiverem sido identificados;
- otimizações possuírem evidência mensurável;
- o consumo de recursos estiver previsível;
- não existirem loops ou polling obviamente desnecessários;
- histórico e logs não crescerem de forma descontrolada;
- otimizações não introduzirem regressões.

---

# 8. ETAPA 4 — Hardening de segurança

Esta deverá ser uma revisão focada especificamente no próprio SeCentral.

Não basta o SeCentral proteger a máquina; o próprio SeCentral precisa possuir uma superfície de ataque reduzida.

---

# 8.1. Modelo de ameaça

Revisar possíveis atacantes:

- usuário local;
- usuário Web autenticado;
- usuário Web não autenticado;
- dispositivo da LAN;
- dispositivo da WAN;
- serviço comprometido;
- processo não privilegiado;
- entrada maliciosa em configuração ou log.

---

# 8.2. Privilégios

Aplicar:

> **least privilege by default**

Revisar:

- operações realmente dependentes de root;
- subprocessos;
- helpers;
- permissões de arquivos;
- sockets;
- grupos;
- capabilities;
- serviços systemd.

Quando possível, utilizar mecanismos como:

- `NoNewPrivileges`;
- restrições de filesystem;
- isolamento de diretórios temporários;
- capabilities mínimas;
- execução com usuário dedicado;

desde que não prejudiquem as funções necessárias do SeCentral.

---

# 8.3. Execução de comandos

Auditar todas as áreas que executem comandos do sistema.

Verificar especialmente:

- command injection;
- shell interpolation;
- argumentos vindos da UI;
- nomes de interface;
- IPs;
- caminhos;
- nomes de arquivos;
- parâmetros de VPN;
- regras de firewall.

Preferir passagem estruturada de argumentos em vez da construção de strings de shell.

---

# 8.4. API e Web UI

Revisar:

- autenticação;
- autorização;
- sessões;
- cookies;
- CSRF;
- XSS;
- CORS;
- validação de entrada;
- path traversal;
- upload/download;
- rate limiting quando aplicável;
- headers de segurança;
- exposição de mensagens internas;
- tratamento de erros.

---

# 8.5. TLS

Verificar:

- certificados;
- chaves privadas;
- permissões;
- protocolos;
- cifras;
- renovação/substituição;
- comportamento quando o certificado é inválido ou inexistente.

---

# 8.6. Firewall

Revalidar toda a filosofia:

```text
propor
   ↓
validar
   ↓
aplicar temporariamente
   ↓
verificar
   ↓
confirmar
   ↓
persistir
```

Em falha:

```text
ROLLBACK
```

A proteção contra lockout do operador deve existir sem tornar regras permanentemente impossíveis de desativar ou editar.

---

# 8.7. Auditoria

Toda ação administrativa relevante deverá responder:

- quem;
- quando;
- de onde;
- qual ação;
- sobre qual recurso;
- valor anterior, quando apropriado;
- novo valor, quando apropriado;
- resultado;
- erro, quando houver.

Credenciais nunca deverão aparecer nessa trilha.

---

# 8.8. Dependências

Revisar:

- dependências Python;
- frontend;
- bibliotecas;
- serviços externos;
- pacotes do sistema;
- versões mínimas;
- compatibilidade;
- dependências abandonadas;
- vulnerabilidades conhecidas.

Também deverá existir uma política clara sobre quando o SeCentral utiliza:

- pacote fornecido pela distribuição;
- binário/repositório oficial;
- código-fonte upstream.

---

# GATE 4 — SECURITY HARDENED

A etapa estará concluída quando:

- a superfície de privilégios tiver sido revisada;
- comandos do sistema tiverem sido auditados;
- segredos estiverem protegidos;
- ações administrativas forem rastreáveis;
- firewall possuir recuperação segura;
- autenticação e API tiverem passado por revisão;
- dependências relevantes tiverem sido analisadas;
- nenhuma vulnerabilidade conhecida classificada como bloqueadora permanecer aberta.

---

# 9. ETAPA 5 — Segundo polimento e Release Candidate

Depois de otimização e hardening, deverá ocorrer um **novo ciclo de polimento**, pois essas etapas inevitavelmente podem introduzir pequenas regressões.

Agora o objetivo é produzir um:

> **Release Candidate**

---

# 9.1. Congelamento total

A partir do RC:

Permitido:

- bugfix;
- correção de vulnerabilidade;
- correção de documentação;
- correção de packaging.

Não permitido:

- nova função;
- nova tela;
- redesign;
- mudança arquitetural não essencial.

---

# 9.2. Limpeza

Revisar:

- código morto;
- CSS duplicado;
- componentes não utilizados;
- endpoints obsoletos;
- mocks;
- TODOs críticos;
- prints/debug temporários;
- logs excessivos;
- arquivos de desenvolvimento;
- dependências não utilizadas.

---

# 9.3. Packaging

Validar o ciclo completo:

```text
source
 ↓
package/build
 ↓
extração
 ↓
instalação limpa
 ↓
inicialização
 ↓
configuração
 ↓
uso
 ↓
reboot
 ↓
upgrade
 ↓
remoção
```

O artefato gerado deverá sempre ser **reextraído e testado**, evitando validar apenas a árvore de desenvolvimento.

---

# 9.4. Web UI embarcada

Garantir que:

- frontend de desenvolvimento;
- frontend compilado;
- bundle incorporado ao Manager;
- versão entregue no pacote

representem exatamente a mesma release.

Esse ponto deverá possuir um guardrail automatizado sempre que possível.

---

# 10. Matriz obrigatória de regressão

O SeCentral deverá possuir uma matriz de regressão executada nos Gates importantes.

## Modos

- Host;
- Gateway.

## Ciclo

- instalação limpa;
- configuração;
- reboot;
- reinício do daemon;
- atualização;
- restauração de configuração;
- remoção quando aplicável.

## Rede

- WAN ativa;
- WAN indisponível;
- LAN ativa;
- mudança de interface;
- perda temporária de rede;
- alteração de IP;
- DNS funcional;
- DNS indisponível.

## Serviços

- firewall;
- DNS;
- DHCP;
- IDS/IPS;
- Tetragon;
- Lynis;
- chkrootkit;
- VPN;
- demais serviços gerenciados.

Para cada serviço:

```text
ausente
instalado
desativado
ativo
falhando
reiniciando
```

---

# 11. Testes de falha

Uma versão estável não pode ser validada apenas no caminho feliz.

Testar deliberadamente:

- daemon encerrado inesperadamente;
- serviço externo que não inicia;
- configuração inválida;
- arquivo ausente;
- permissão negada;
- interface inexistente;
- DNS indisponível;
- perda da WAN;
- VPN derrubada;
- firewall inválido;
- reboot durante alteração;
- disco com pouco espaço;
- logs muito grandes;
- timeout;
- resposta incompleta de serviço;
- backend indisponível enquanto a Web UI permanece aberta.

O sistema deverá falhar de maneira **previsível, explicável e recuperável**.

---

# 12. ETAPA 6 — Validação em ambiente real

Após o Release Candidate, iniciar testes em máquinas representativas do uso real.

O objetivo não será encontrar apenas bugs óbvios, mas observar:

- estabilidade prolongada;
- uso de memória;
- crescimento de logs;
- recuperação após reboot;
- recuperação depois de perda da rede;
- alterações de configuração;
- comportamento de serviços;
- atualização de métricas;
- estabilidade do frontend;
- estabilidade do daemon;
- funcionamento da auditoria;
- comportamento de segurança;
- impacto sobre a máquina protegida.

---

# 12.1. Cenários Host

Validar principalmente:

- proteção da própria máquina;
- gerenciamento de firewall;
- DNS;
- IDS/IPS;
- auditoria;
- Segurança;
- VPN;
- painel;
- serviços;
- reboot;
- atualizações.

A correção de problemas descobertos no Gateway não deverá presumir automaticamente que eles são exclusivos do Gateway.

Sempre verificar se a causa raiz também existe no Host.

---

# 12.2. Cenários Gateway

Validar:

```text
WAN → Gateway
LAN → Gateway
LAN → WAN
Gateway → WAN
```

Incluindo:

- NAT;
- DHCP;
- DNS;
- firewall;
- IDS/IPS;
- VPN;
- métricas;
- conexões;
- políticas;
- reboot;
- recuperação de serviços.

---

# 13. Gate final de publicação

A versão somente deverá ser declarada publicável quando:

## Funcionalidade

- [ ] módulos previstos estão implementados;
- [ ] Tetragon está funcional;
- [ ] Lynis está funcional;
- [ ] chkrootkit está funcional;
- [ ] VPN está funcional;
- [ ] nenhuma função crítica é somente visual.

## Bugs

- [ ] zero P0 conhecido;
- [ ] zero P1 conhecido;
- [ ] P2 restantes foram explicitamente avaliados;
- [ ] P3 não comprometem compreensão ou operação.

## UI

- [ ] tema claro revisado;
- [ ] tema escuro revisado;
- [ ] responsividade revisada;
- [ ] scroll revisado;
- [ ] tabelas revisadas;
- [ ] gráficos revisados;
- [ ] filtros revisados;
- [ ] modais revisados;
- [ ] feedback de ações revisado.

## Backend

- [ ] logs revisados;
- [ ] erros tratados;
- [ ] timeouts definidos;
- [ ] subprocessos controlados;
- [ ] serviços recuperam corretamente;
- [ ] estados enviados ao frontend correspondem ao estado real.

## Performance

- [ ] baseline criado;
- [ ] consumo de CPU aceitável;
- [ ] RAM estável;
- [ ] logs controlados;
- [ ] UI responsiva;
- [ ] processamento de eventos estável.

## Segurança

- [ ] privilégios revisados;
- [ ] API revisada;
- [ ] autenticação revisada;
- [ ] TLS revisado;
- [ ] segredos revisados;
- [ ] firewall revisado;
- [ ] execução de comandos revisada;
- [ ] dependências revisadas;
- [ ] auditoria revisada.

## Packaging

- [ ] build limpo;
- [ ] pacote recriado;
- [ ] pacote reextraído;
- [ ] instalação limpa realizada;
- [ ] reboot testado;
- [ ] atualização testada;
- [ ] bundle Web UI conferido.

## Modos

- [ ] Host aprovado;
- [ ] Gateway aprovado;
- [ ] regressão cruzada aprovada.

## Produção

- [ ] RC utilizado em ambiente real;
- [ ] estabilidade observada;
- [ ] falhas críticas encontradas foram corrigidas;
- [ ] regressão final executada após a última correção.

---

# 14. Definition of Done da versão publicável

A release poderá ser considerada concluída quando:

> O SeCentral puder ser instalado em um sistema suportado, configurado, reiniciado, utilizado e atualizado sem intervenção manual inesperada; seus serviços reportarem estados reais; falhas forem tratadas de maneira segura; funções administrativas forem auditáveis; Host e Gateway permanecerem operacionais; e nenhuma falha conhecida comprometer segurança, estabilidade ou as funcionalidades essenciais.

---

# 15. Regra para evitar perda de foco

Durante todo o restante do desenvolvimento, qualquer nova ideia deverá passar por uma pergunta:

> **Isso é necessário para publicar a versão atual com segurança e qualidade?**

Se a resposta for **sim**:

```text
ROADMAP ATUAL
```

Se a resposta for **não**:

```text
BACKLOG PÓS-RELEASE
```

Exemplos de itens que devem ir para o backlog:

- novos módulos;
- dashboards adicionais;
- novas integrações;
- recursos avançados não essenciais;
- redesign de telas já satisfatórias;
- novas formas de visualização;
- recursos experimentais;
- funcionalidades “seria legal ter”.

Isso não significa abandonar essas ideias.

Significa **proteger a release atual delas**.

---

# 16. Ordem recomendada de execução

## AGORA

### Marco A — Feature Complete

1. concluir Tetragon;
2. concluir Lynis;
3. concluir chkrootkit;
4. uniformizar a tela de Segurança;
5. implementar VPN;
6. eliminar funções incompletas relacionadas a esses módulos;
7. executar regressão.

**Resultado:** nenhuma funcionalidade prevista permanece incompleta.

---

## DEPOIS

### Marco B — Stabilized

1. auditoria funcional tela por tela;
2. correção dos bugs;
3. polimento visual;
4. padronização da UX;
5. eliminação de funções falsas ou incompletas;
6. regressão Host/Gateway.

**Resultado:** produto consistente.

---

## EM SEGUIDA

### Marco C — Optimized

1. medir;
2. identificar gargalos;
3. otimizar backend;
4. otimizar frontend;
5. otimizar serviços;
6. controlar logs;
7. regressão.

**Resultado:** produto eficiente.

---

## DEPOIS

### Marco D — Hardened

1. threat model;
2. revisão de privilégios;
3. revisão de execução de comandos;
4. revisão da API;
5. revisão Web;
6. revisão TLS;
7. revisão firewall;
8. revisão de segredos;
9. revisão de dependências;
10. testes ofensivos/negativos;
11. regressão.

**Resultado:** produto endurecido.

---

## FINALMENTE

### Marco E — Release Candidate

1. congelamento total;
2. limpeza do código;
3. segundo polimento;
4. geração do pacote;
5. reextração;
6. instalação limpa;
7. testes completos;
8. correção somente de bugs;
9. novo RC quando necessário.

**Resultado:** candidato real à publicação.

---

## ÚLTIMO MARCO

### Marco F — Stable

1. implantação controlada;
2. teste real Host;
3. teste real Gateway;
4. observação de estabilidade;
5. testes de falha e recuperação;
6. correção dos últimos bloqueadores;
7. regressão final;
8. build final;
9. documentação;
10. publicação.

**Resultado:**

# SECENTRAL — STABLE / PUBLICÁVEL

---

# 17. Filosofia desta fase

O desenvolvimento do SeCentral muda de mentalidade neste ponto.

Antes:

> **“O que ainda podemos adicionar?”**

Agora:

> **“O que ainda pode dar errado?”**

Depois:

> **“Conseguimos provar que isso está pronto para ser utilizado?”**

Quando a resposta para a última pergunta for consistentemente **sim**, a versão está pronta para publicação.

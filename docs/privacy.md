# Privacidade e proteção de dados

Um firewall observa o tráfego de pessoas. Este documento descreve o que o
SECENTRAL guarda, por quanto tempo e o que sai da máquina. Quem instala e opera o
sistema responde pelo tratamento desses dados, inclusive perante a LGPD.

## Dados gravados na máquina

| Dado | Conteúdo | Retenção |
|---|---|---|
| Conexões | IPs, portas, domínio associado, processo e usuário local, volume e horários | período configurado |
| Eventos de firewall | IPs, portas, interface, regra e ação, sem o conteúdo dos pacotes | período configurado |
| Auditoria administrativa | usuário, ação, alvo, IP de origem e resultado | período configurado |
| Métricas do Dashboard | totais de CPU, memória, tráfego e DNS | período configurado |
| Dispositivos da rede | MAC, IP, nome, tipo, primeira e última vez visto | **sem expiração**; remoção individual em Rede |
| Usuários do painel | nome, e-mail, hash da senha, último IP e horários de acesso | até a exclusão da conta |

O período vem de **Configurações → Geral**: 90 dias por padrão, de 1 a 3650. O
botão de expurgo em **Manutenção** aplica o mesmo período imediatamente.

As consultas DNS recentes exibidas na tela DNS ficam apenas na memória do Manager
e somem quando ele reinicia. O domínio associado a uma conexão, porém, é gravado
junto com ela.

Suricata, Unbound, Tetragon, Lynis, chkrootkit e o journal do systemd mantêm os
próprios registros, com retenção definida por cada um.

## Dados que saem da máquina

O SECENTRAL não tem telemetria nem conta em nuvem. Ele se comunica com terceiros
para:

- **resolver DNS:** as consultas vão para os servidores escolhidos em DNS, que
  veem os domínios consultados;
- **baixar blocklists e regras do IDS:** cada fonte habilitada vê o IP público;
- **testar a conectividade:** acessos a `1.1.1.1`, `9.9.9.9` e `cloudflare.com`;
- **instalar e atualizar:** repositórios da distribuição, `go.dev` e `nodejs.org`.

## Backup

O backup exportado é criptografado e não inclui conexões, eventos de firewall,
métricas nem auditoria. Ele **inclui** as contas de usuário e o inventário de
dispositivos, portanto continua contendo dados pessoais. A chave privada do
WireGuard não faz parte do banco e precisa de cópia separada.

## Recomendações ao operador

- Use o menor período de retenção que atenda à sua necessidade.
- Informe as pessoas da rede de que o tráfego é registrado, e por quê.
- Crie uma conta por administrador, para que a auditoria identifique quem agiu.
- Remova dispositivos que deixaram a rede; eles não expiram sozinhos.
- Não publique exportações CSV, logs ou capturas de uma instalação real.

## Capturas de tela do repositório

As imagens em `docs/screenshots` usam dados fictícios e são geradas sem acessar
nenhuma instalação:

```bash
make frontend
node tools/visual/capture-screenshots.mjs
```

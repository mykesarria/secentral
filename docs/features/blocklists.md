# Blocklists DNS/RPZ e IP/nftables

SECENTRAL combines every enabled DNS source into one locally generated Unbound
Response Policy Zone (RPZ). The aggregate design is intentional: it permits
consistent precedence between hard threat feeds, uBlock/AdGuard exceptions,
manual overrides and safety canaries without depending on the order of many
independent RPZ zones.

## Managed files

Static resolver integration:

```text
/etc/unbound/unbound.conf.d/secentral.conf
/etc/unbound/unbound.conf.d/secentral-rpz.conf
```

Generated state:

```text
/var/lib/unbound/secentral/rpz/secentral.rpz
/var/lib/unbound/secentral/rpz/secentral.rpz.previous
/var/lib/secentral/blocklist/cache/*.source
```

Configuration belongs under `/etc`; generated policy belongs under `/var/lib`.
The zone is always present and syntactically valid, including when no source is
enabled. Files in `blocklist/cache` are raw, parser-validated, per-source
last-known-good copies; they are data files and are never executed.

## Supported source formats

| Format | Accepted input | Normalized DNS scope |
|---|---|---|
| `hosts` | `0.0.0.0 host.example` and aliases | exact hostname |
| `domains` | one hostname per line | exact hostname |
| `domains` | explicit `*.example.com` | descendants only; the apex remains untouched |
| `domains_wildcard` | bare `example.com` | apex + descendants by declared source contract |
| `domains_wildcard` | explicit `*.example.com` | descendants only |
| `ublock` | `||example.com^` | apex + descendants |
| `ublock` | a lone valid hostname / HOSTS record | exact hostname |
| `adguard` | same DNS-safe hostname forms | exact or subtree as written |
| `regex` | only expressions provably reducible to DNS names | exact, descendants or subtree without approximation |
| `unbound` | blocking `local-zone:` directives | local-zone apex + descendants, compiled into the managed RPZ |
| `rpz` | native QNAME `CNAME .` / `rpz-passthru.` records | exact, wildcard-only or subtree as declared |
| `auto` | bounded syntax detection for custom DNS lists | detected parser semantics |
| `cidr` | IPv4/IPv6 address or prefix | nftables IP set, not RPZ |

The DNS model deliberately keeps three different QNAME scopes: **exact**,
**descendants only**, and **subtree (apex + descendants)**. Therefore
`*.facebook.com` can never become an implicit block for `facebook.com`; the RPZ
writer emits only `*.facebook.com CNAME .` for a descendants-only rule. A plain
HOSTS/domain entry remains exact, and the engine never infers a parent wildcard
merely because many child names are present.

`domains_wildcard` is explicit rather than auto-detected because a bare
`example.com` file is syntactically indistinguishable from an exact-domain
feed; only the source contract tells SECENTRAL whether descendants are intended.

## Browser-filter translation boundary

uBlock Origin and EasyList are browser filtering languages, while RPZ is DNS
policy. SECENTRAL therefore translates only unconditional hostname rules that
have a faithful DNS equivalent.

Accepted browser-filter features:

```text
||tracker.example^                 subtree block
@@||allowed.example^              subtree PASSTHRU
||forced.example^$important       block that ignores browser exceptions
||disabled.example^$badfilter     disables the matching supported rule
0.0.0.0 hosts-entry.example       exact HOSTS-style block
plain-host.example                exact HOSTS-style block
```

Deliberately skipped:

- cosmetic and procedural filters (`##`, `#@#`, `#?#`, and related forms);
- URL paths and substring filters;
- browser regex rules that are not exactly reducible to DNS QNAME scope;
- request/resource types such as `$script`, `$image`, `$xhr`;
- first/third-party and source-site conditions;
- `domain=`, `from=`, `to=`, redirects, CSP and `removeparam`;
- browser-specific or response-rewrite actions such as `dnsrewrite`;
- malformed expressions such as `^^||facebook.com`.

Skipped rules are counted per source and returned by the update API. They are
never broadened to an apex-domain block.

The automatic parser is intentionally conservative. It detects Unbound
`local-zone`, native RPZ, uBlock/AdGuard, HOSTS, DNS-reducible regex and
plain-domain feeds from a bounded prefix, then runs the same strict parser used
by an explicitly selected format. Unknown or ambiguous content falls back to
the plain-domain parser, where punctuation from browser rules is rejected
instead of treated as a hostname. A wildcard-domain feed must still be declared
as `domains_wildcard`, because its bare lines have no syntax that distinguishes
them from exact-domain lists.

## OISD Big

The built-in OISD Big catalog entry uses OISD's official Unbound endpoint:

```text
https://big.oisd.nl/unbound
```

SECENTRAL does **not** include downloaded Unbound configuration verbatim. The
parser accepts only declarative blocking `local-zone:` records, validates and
normalizes the zone name, and feeds the resulting subtree policy through the
same aggregate RPZ pipeline, precedence rules, public-suffix protection,
canaries, `unbound-checkconf`, atomic install and rollback used by every other
source. Other resolver directives from a remote file are ignored.

On upgrade, the built-in database seed refreshes the OISD URL and format while
preserving the operator's existing enabled/disabled state and counters. The
raw-source cache key includes the source URL, so an old `domainswild` cache is
not mistaken for the new Unbound-formatted feed.

## Precedence

The aggregate policy is deterministic:

1. Manual whitelist and SECENTRAL protected canaries.
2. Native DNS threat feeds (`hosts`, `domains`, wildcard domains, Unbound/RPZ) and manual blacklist.
3. Browser `$important` hostname rules.
4. Ordinary browser hostname rules.
5. DNS-safe exceptions from browser lists and native RPZ feeds.

A source exception cannot punch through a native malware feed, `$important`
rule or manual blacklist. When an ordinary browser subtree block and a narrower
exception share the same root, SECENTRAL splits the block into the remaining
exact or descendants-only scope instead of emitting conflicting RPZ CNAME
actions for the same owner. Native `rpz-passthru.` records are therefore retained
instead of silently discarded, but remain lower priority than authoritative
threat policy from another enabled source. An exact hard block can coexist with
a descendant-only PASSTHRU, so an exception can allow subdomains without
disabling the authoritative apex block.

## Overrides manuais

`GET /api/dns/overrides` mantém um contrato de coleção: quando não existem
entradas, responde `[]`, nunca `null`. A interface também normaliza respostas
vazias antes de separar whitelist e blacklist, evitando erros no primeiro
acesso de uma instalação sem overrides cadastrados.

A administração visual de upstream, cache, serviço, listas DNS e overrides
pertence à [tela DNS](dns.md). Em `/app`, essa feature consulta
`GET /api/blocklists?category=dns` diretamente e não depende do estado global
da tela geral de Blocklists.

Public and private suffix boundaries are rejected as block targets. They may be
used as PASSTHRU canaries. A protected shared-hosting apex does not prevent a
more specific malicious tenant from being blocked.

## RPZ actions

SECENTRAL currently generates QNAME policies with three distinct scopes:

```dns
exact-only.example                 CNAME .
*.descendants-only.example         CNAME .
subtree.example                    CNAME .
*.subtree.example                  CNAME .
allowed.example                    CNAME rpz-passthru.
*.allowed.example                  CNAME rpz-passthru.
```

`CNAME .` is the RPZ NXDOMAIN action. `CNAME rpz-passthru.` makes an explicit
policy hole. Exact HOSTS/plain-domain rules emit only the apex record; an
explicit wildcard emits only the wildcard owner; a subtree emits both.

## Transaction and rollback

An update performs the following transaction:

1. Download every enabled source with concurrency, bounded retries and size
   limits.
2. Parse, normalize IDNs, reject public-suffix blocks and collect statistics.
3. Save each successfully parsed response atomically as its last-known-good
   source copy.
4. If a source is temporarily unavailable, reuse only its already validated
   copy and return a warning identifying that source.
5. If a source fails and has no valid copy, abort while preserving the previous
   aggregate zone.
6. Merge exact, descendants-only and subtree blocks, exceptions and manual overrides.
7. Compact only records whose coverage is provably equivalent; exact + descendants at the same root may become a subtree, but sibling exact names are never generalized into a parent wildcard.
8. Apply source-aware count and protected-domain canary checks.
9. Write a temporary RPZ file with a monotonic SOA serial, `fsync`, and
   atomically rename it.
10. Run `unbound-checkconf` on the complete resolver configuration.
11. Reload active Unbound.
12. Restore `.previous` automatically if validation or reload fails.

Disabling the final enabled source is treated as an explicit request to clear
downloaded policy. The updater still rebuilds an empty but valid aggregate zone,
so records from a previously enabled source cannot remain stale indefinitely.

The single-list update endpoint also rebuilds from the complete enabled set;
otherwise refreshing one source would erase the others from the aggregate RPZ.
The UI serializes those actions so multiple list buttons cannot enqueue
duplicate aggregate rebuilds on a slower live system.

O canário de volume compara a quantidade anterior apenas quando as fontes DNS,
formatos e overrides continuam iguais. Habilitar, desabilitar ou substituir uma
lista recalibra a referência depois de a nova política passar pelos limites
absolutos, validação do Unbound e domínios protegidos. Isso permite, por
exemplo, ativar uma lista de 150 mil domínios depois de uma política de 20 mil
sem classificar a mudança administrativa como corrupção.

O estado fica em `SECENTRAL_BLOCKLIST_SNAPSHOT` como JSON versionado com
`domain_count` e `policy_signature`. O contador simples escrito por versões
anteriores é migrado na primeira atualização bem-sucedida; como ele não
identifica as fontes antigas, não é usado para uma comparação percentual.

## Large feeds

Downloads default to 128 MiB per source, browser/domain parsing defaults to
two million accepted rules per source, native RPZ parsing to 2.5 million input
records, and the final aggregate to six million emitted records. Very large
combinations, especially aggressive threat-intelligence feeds, can require
substantial memory in both the updater and Unbound. Large feeds are shipped
disabled and should be enabled one at a time while monitoring:

```bash
systemctl status unbound
journalctl -u unbound
unbound-control stats_noreset
sudo secentral-doctor
```

High-memory installations may raise the safety ceilings in
`/etc/secentral/daemon.env` and restart the Netdaemon:

```ini
SECENTRAL_BLOCKLIST_MAX_DOWNLOAD_MIB=128
SECENTRAL_BLOCKLIST_MAX_SOURCE_RULES=2000000
SECENTRAL_BLOCKLIST_MAX_SOURCE_RPZ_RECORDS=2500000
SECENTRAL_BLOCKLIST_MAX_AGGREGATE_RULES=3000000
SECENTRAL_BLOCKLIST_MAX_RPZ_RECORDS=6000000
SECENTRAL_BLOCKLIST_SOURCE_CACHE=/var/lib/secentral/blocklist/cache
```

The values are bounded by the application and invalid settings fall back to the
safe defaults. Increasing them does not guarantee that the host has enough RAM;
it only removes the software guardrail.

## IP feeds

Spamhaus DROP remains an IP/CIDR source. It is handled by the nftables IP
blocklist path and is not converted to DNS RPZ. IPv4 and IPv6 prefixes are
normalized, merged into interval ranges and installed atomically in the
persistent `blocklist_ipv4` and `blocklist_ipv6` sets through Netlink. Built-in
drop rules consult the family-specific set for:

- inbound source addresses;
- outbound destination addresses;
- both directions of forwarded traffic in Gateway mode.

Além do formato de um IP/CIDR por linha, o parser aceita o formato tabular da
DShield Recommended Block List (`início`, `fim`, `prefixo`, metadados). O
intervalo só é aceito quando os três primeiros campos descrevem exatamente a
mesma rede; uma fonte não vazia sem nenhuma entrada reconhecível falha de forma
explícita em vez de aparecer como aplicada com zero entradas.

Antes da aplicação global, redes locais, loopback, link-local, documentação,
multicast e outros prefixos reservados críticos são removidos. Isso permite
usar agregados como FireHOL Level 1 sem bloquear a interface administrativa ou
o tráfego local. Para bloquear deliberadamente uma dessas redes, o operador
deve criar uma regra de Firewall com chain, direção e família explícitas.

The canonical policy is persisted as data, not as an executable nftables
configuration fragment:

```text
/var/lib/secentral/blocklist/ip-cidrs.txt
```

The netdaemon restores that snapshot into the kernel after boot. The obsolete
`/etc/secentral/blocklist-ips.nft` development artifact is removed during
installation. The obsolete EDROP catalog entry is removed during database
catalog migration because Spamhaus has merged EDROP into DROP.

The two address widths are never mixed. Terminal ranges that reach the final
IPv4 or IPv6 address use the native Netlink closing key, avoiding overflow on
feeds such as FireHOL Level 1 (`224.0.0.0/3`). A failed validation or kernel update
preserves the previous aggregate policy, and applying an empty selection clears
stale elements from both sets. The update response reports `ip_cidrs_ipv4` and
`ip_cidrs_ipv6`, plus `ip_cidrs_skipped_protected`; the Firewall toast shows
both installed totals and any protected prefixes ignored after a successful
apply.

### Administração na tela Firewall

Em `/app`, as listas IP pertencem à subguia **Firewall → Blocklists IP**. A
antiga entrada independente da barra lateral foi removida para deixar explícita
a separação:

- listas de domínio e overrides: tela DNS;
- listas de endereço/rede: tela Firewall.

O frontend solicita apenas `GET /api/blocklists?category=ip`. Spamhaus DROP,
FireHOL Level 1 e Abuse.ch Feodo Tracker são pré-configuradas e permanecem
desativadas em instalações novas. Habilitar ou desabilitar altera a seleção
administrativa; **Atualizar e aplicar** efetiva o conjunto agregado.

Os quatro resumos da subguia são derivados da API. A interface não apresenta
mais os valores fictícios de “última atualização” ou “drops por blocklist”. O
backend ainda não mantém proveniência de cada match nftables, portanto não
atribui drops a uma fonte específica.

## Diagnóstico de bloqueios

O objetivo de diagnóstico é permitir que o administrador descubra por que um
site não abriu e aplique uma exceção consciente. Essa visão deve registrar o
evento de bloqueio real, não inferi-lo a partir do `conntrack`, porque uma
resposta RPZ `NXDOMAIN` impede que a conexão remota chegue a existir.

O Manager já recebe respostas `CLIENT_RESPONSE` por dnstap, inclusive respostas
sem A/AAAA. Com `rpz-signal-nxdomain-ra: yes`, um `NXDOMAIN` produzido pela
RPZ vem com RA desmarcado e pode ser distinguido de um domínio legitimamente
inexistente no upstream. A API `GET /api/dns/events` mantém uma janela limitada
e ordenada dos eventos recentes com:

- horário e cliente que realizou a consulta;
- domínio consultado e ação efetiva do RPZ;

Os totais bloqueados/permitidos alimentam `/api/dns/stats`, `/api/metrics` e os
deltas persistidos no histórico compacto do Dashboard. O detalhamento recente
fica em memória e recomeça quando o Manager reinicia.

A tela DNS já oferece o atalho **Permitir domínio**, que cria a whitelist e
reaplica a política. Permanecem como evolução do diagnóstico:

- lista, regra manual ou política responsável;
- quantidade de repetições dentro de uma janela;

Como as fontes habilitadas são compactadas em uma única zona RPZ, essa
funcionalidade também exige um índice de proveniência
`domínio/política -> fonte`. Bloqueios por nftables e eventos do Suricata terão
coletores próprios e não devem ser apresentados como se fossem consultas DNS.
Alertas IDS sem ação de `drop` também não devem ser classificados como
bloqueios.

A lista recente prova a decisão RPZ efetivamente observada, mas ainda não
identifica qual fonte agregada originou a regra. A indicação de política na tela
de Conexões continua tendo semântica própria e não substitui o evento DNS.

## Cadastro e confirmação na interface Vue

Na subguia do Firewall, **Adicionar lista** abre um formulário próprio do
SECENTRAL com nome e URL HTTPS. Categoria e formato são fixos em `ip` e `cidr`,
impedindo que uma fonte DNS seja cadastrada no local errado. A tela DNS mantém
seu formulário específico e a detecção dos formatos de domínio.

A exclusão usa o diálogo compartilhado do projeto e identifica a lista antes
da remoção. Somente fontes personalizadas exibem essa ação; o catálogo
pré-configurado permanece estável entre atualizações do software.

## Download security

The privileged updater accepts only absolute HTTPS URLs without embedded
credentials. It does not inherit proxy environment variables, limits redirects,
resolves every redirect target itself and refuses loopback, private, link-local,
multicast, unspecified, carrier-grade NAT and benchmark ranges. This prevents a
custom blocklist URL from becoming an SSRF path to local administration or
metadata services.

## Diagnostics and compatibility tests

The normal verification suite checks parser behavior, rollback, monotonic RPZ
serials, compaction and IP snapshot handling. Optional live compatibility tests
download representative current feeds:

```bash
./scripts/verify.sh --lists
```

That test covers native HaGeZi RPZ, OISD wildcard domains and a uBlock asset.
The update API returns the effective/detected format and counters for accepted,
cosmetic, contextual, malformed and public-suffix rules for each source.

# Documentação do SECENTRAL

Este diretório separa documentação atual de relatórios históricos. Para alterar
uma funcionalidade, atualize também o documento da categoria correspondente.

## Arquitetura

- [Visão geral e estrutura do projeto](architecture/overview.md)
- [Arquitetura e migração do frontend](architecture/frontend.md)
- [Limite Manager / Net-Daemon](architecture/manager-netdaemon.md)
- [Controle canônico de serviços](architecture/service-control.md)
- [Persistência SQLite](architecture/database.md)
- [Inventário HTTP gerado](generated/http-routes.md)
- [Inventário IPC gerado](generated/ipc-actions.md)
- [Inventário de páginas Vue gerado](generated/frontend-pages.md)

## Funcionalidades

- [Login e ciclo de sessão](features/login-and-session.md)
- [Tela Dashboard](features/dashboard.md)
- [Tela e API de Firewall](features/firewall.md)
- [Tela e API de NAT](features/nat.md)
- [Tela e API de DNS](features/dns.md)
- [Tela e API de Conexões](features/connections.md)
- [Central de Rede — Interfaces, Rotas e DHCP](features/network.md)
- [Blocklists DNS/RPZ e IP/nftables](features/blocklists.md)
- [Tela e API de Configurações / Settings](features/settings.md)
- [Configurações: backend, API e segurança](features/settings-backend.md)
- [Central de Segurança — arquitetura e fases](features/security.md)
- [Tetragon eBPF — observabilidade de runtime](features/tetragon.md)

## Operação

- [Privacidade e proteção de dados](privacy.md)
- [Política de segurança](../SECURITY.md)
- [Desinstalação e restauração da máquina](operations/uninstall.md)
- [Compatibilidade de serviços Linux](operations/linux-service-compatibility.md)

## Desenvolvimento

- [Política de validação](development/validation.md)
- [Verificador funcional do frontend](testing/frontend-functional-verifier.md)
- [Checklist do verificador frontend R12.4](testing/frontend-functional-verifier-r12.4-vm-checklist.md)
- [Build, validação e artefatos](development/build-and-release.md)
- [Guia rápido para manutenção](development/maintenance-guide.md)
- [Ideias e releases futuras](roadmap/future-releases.md)
- [Guia do frontend](../webui/README.md)

## Design

- [Identidade visual Fluent / WinUI 3](design/secentral-identidade-visual-fluent-design.html)

## Relatórios históricos

Os arquivos abaixo registram o estado de entregas específicas. Eles não
substituem a política de validação nem comprovam o estado do código atual.

- [Entrega dnstap e Conexões](reports/delivery-dnstap-connections.md)
- [Relatório de validação dnstap/Conexões](reports/delivery-validation-report.txt)
- [Integração da identidade Fluent 0.3 — 2026-08-10](reports/fluent-design-0.3-2026-08-10.md)
- [Relatório de correções dos serviços Linux](reports/linux-service-fixes-validation.txt)
- [Patch SPA, instalador e DNS — 2026-07-28](reports/patch-spa-installer-dns-2026-07-28.md)
- [Migração nativa da tela de Conexões — 2026-07-28](reports/native-connections-migration-2026-07-28.md)
- [Migração nativa da tela de Firewall — 2026-07-28](reports/native-firewall-migration-2026-07-28.md)
- [Migração nativa da tela de NAT — 2026-07-28](reports/native-nat-migration-2026-07-28.md)
- [Migração nativa da tela de DNS — 2026-07-28](reports/native-dns-migration-2026-07-28.md)
- [Migração nativa da tela Dashboard — 2026-07-28](reports/native-dashboard-migration-2026-07-28.md)
- [Lista vazia de overrides DNS — 2026-07-28](reports/dns-overrides-empty-list-2026-07-28.md)
- [Mockup nativo do Tetragon — 2026-07-28](reports/tetragon-mockup-2026-07-28.md)
- [Promoção total das telas para Vue — 2026-07-28](reports/full-vue-screen-migration-2026-07-28.md)
- [Controles tematizados de Conexões — 2026-07-28](reports/connections-themed-controls-2026-07-28.md)
- [Controles e diálogos tematizados em todas as telas — 2026-07-29](reports/themed-native-controls-2026-07-29.md)
- [Dashboard e resiliência de blocklists — 2026-07-29](reports/dashboard-dns-resilience-2026-07-29.md)
- [Dashboard, conntrack e canário DNS — 2026-07-29](reports/dashboard-conntrack-dns-canary-2026-07-29.md)
- [Gráfico temporal de Conexões — 2026-07-29](reports/connections-temporal-chart-2026-07-29.md)
- [Análise e paginação de Conexões — 2026-07-29](reports/connections-analytics-pagination-2026-07-29.md)
- [Interação dos gráficos e layout de filtros — 2026-07-29](reports/chart-interactions-filter-layout-2026-07-29.md)
- [Dashboard histórico e telemetria DNS/RPZ — 2026-07-29](reports/dashboard-history-dns-chart-2026-07-29.md)
- [Período global do Dashboard e layout de Estados TCP — 2026-07-30](reports/dashboard-global-period-connections-layout-2026-07-30.md)
- [Contabilização DNS/RPZ por dnstap — 2026-07-30](reports/dnstap-rpz-accounting-2026-07-30.md)
- [Serviços de rede e operação de eventos DNS — 2026-07-30](reports/connections-network-services-dns-operations-2026-07-30.md)
- [Prontidão IPv6 no Firewall e Blocklists — 2026-07-30](reports/ipv6-readiness-firewall-blocklists-2026-07-30.md)

- [Auditoria de backend, build e integridade](reports/backend-integrity-audit-2026-08-04.md)
- [Checklist de backend e Config na VM](testing/backend-integrity-vm-checklist.md)
- [Relatório de consolidação R12](reports/RELATORIO-CONSOLIDACAO-SECENTRAL-R12.md)
- [Relatório do verificador funcional frontend R12.4](reports/RELATORIO-VERIFICADOR-FUNCIONAL-FRONTEND-SECENTRAL-R12.4.md)
- [Checklist de consolidação R12 na VM](testing/consolidation-r12-vm-checklist.md)

- [Checklist de VM R12.5 — build e verificador frontend](testing/frontend-functional-verifier-r12.5-vm-checklist.md)
- [Relatório R12.5 — build e verificador frontend](reports/RELATORIO-CORRECOES-BUILD-E-VERIFICADOR-SECENTRAL-R12.5.md)

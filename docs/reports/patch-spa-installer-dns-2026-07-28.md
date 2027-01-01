# Patch SPA, instalador e DNS — 2026-07-28

## Escopo

- eliminar o `301` no fallback de rotas da SPA Vue;
- impedir que uma falha de testes seja mascarada por builds posteriores;
- exibir progresso e repetir os testes de prontidão/DNS do Unbound;
- definir o escopo atual da identificação de processo e do filtro de
  infraestrutura local;
- registrar o diagnóstico unificado de bloqueios como roadmap.

## Resultado

| Validação | Estado | Evidência |
|---|---|---|
| Sintaxe Bash | PASS | `bash -n` no instalador e scripts de validação |
| Regressão fail-fast | PASS | `go test` simulado falha e nenhum `go build` posterior é chamado |
| Helper de retries | PASS | encerra na primeira tentativa bem-sucedida e falha ao esgotar o limite |
| Paridade Vue | PASS | login, 13 telas, CSS, JavaScript, sidebar, topbar e overlays |
| Type-check Vue | PASS | `vue-tsc --noEmit` |
| Build Vite | PASS | bundle de produção gravado em `cmd/manager/web/app` |
| Suite Go | SKIP | o ambiente de edição não disponibilizou um toolchain Go real |
| Instalação Linux real | NOT RUN | requer VM Linux com systemd, nftables e Unbound |

`SKIP` e `NOT RUN` não são tratados como aprovação.

## Decisões da tela de Conexões

O filtro **Mostrar conexões locais** é adequado nesta fase. Ele oculta por
padrão loopback, `localhost` e fluxos estritamente internos da própria máquina,
sem esconder dispositivos privados da LAN no modo Gateway.

A identificação de processo por fotografia de `/proc` continua disponível como
metadado experimental do backend, mas foi retirada da tabela, detalhes, busca e
CSV. Fluxos curtos e processos já encerrados tornam a cobertura insuficiente
para apresentá-la como informação confiável.

## Validação pendente na VM

```bash
go test ./...
sudo ./installer/install.sh --rebuild
```

Na instalação, uma falha da suite Go deve encerrar imediatamente o processo. O
teste do Unbound deve mostrar as tentativas de prontidão, consulta local e
resolução upstream.

# Build, validação e artefatos

## Requisitos

- Go conforme a versão declarada em `go.mod`;
- Node.js e npm compatíveis com `webui/package-lock.json`;
- Python 3 para verificadores;
- ferramentas do sistema somente para testes de integração específicos.

## Comandos canônicos

```bash
make format             # aplica gofmt
make format-check       # verifica formatação sem alterar
make check-contracts    # API, IPC, RBAC e preservação R11
make test-backend       # testes Go
make test-frontend      # type-check e build Vue
make build              # Manager e Net-Daemon
make build-all          # frontend e binários
make verify             # validação completa
make docs-generate      # inventários de rotas, IPC e páginas
make docs-check         # falha se inventários estiverem desatualizados
make package-source     # pacote de fonte reproduzível
make package-evidence   # relatórios e código arquivado, separados da fonte
make package-release    # valida e gera os dois pacotes
```

Use `GO=/caminho/para/go` quando o binário padrão não for a versão correta.

## Separação de conteúdo

- `dist/`: binários, frontend compilado e pacotes gerados;
- `docs/reports/`: evidências históricas e relatórios de validação;
- `docs/archive/`: código histórico que não participa do build;
- `docs/generated/`: inventários reproduzíveis;
- raiz do repositório: somente arquivos necessários para desenvolvimento,
  build, instalação e documentação de entrada.

`make package-source` exclui `.git`, `dist`, `node_modules`, caches,
`docs/archive` e as capturas ou logs pesados em `docs/reports`. Relatórios
textuais permanecem para manter a documentação navegável. O pacote completo de
evidências e referências históricas é gerado por `make package-evidence`.

## Fonte de verdade do frontend

Edite Vue, TypeScript e CSS em `webui/src`. Nunca corrija manualmente os chunks
em `cmd/manager/web/app/assets`; eles devem ser produzidos por `npm run build`.

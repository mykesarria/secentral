# Pacote-fonte enxuto

O repositório pode manter capturas e relatórios visuais históricos para auditoria,
mas esses arquivos não fazem parte do runtime. Use o alvo abaixo para produzir a
entrega do código-fonte sem `node_modules`, binários, caches, screenshots de QA e
logs transitórios:

```bash
make package-source
```

O arquivo e o respectivo SHA-256 são gravados em `dist/`. O pacote mantém:

- fontes Go e Vue/TypeScript;
- frontend compilado incorporado pelo Manager;
- instalador, units e configurações;
- testes e scripts de verificação;
- documentação textual.

São omitidas somente saídas geradas e capturas históricas sem participação no
funcionamento do SECENTRAL.

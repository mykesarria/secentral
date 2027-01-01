# Como contribuir

> O projeto está em desenvolvimento e ainda muda bastante. Antes de um trabalho
> grande, abra uma issue para combinar a direção.

1. Prepare o ambiente conforme o [README](README.pt-BR.md#requisitos-de-desenvolvimento).
2. Escreva primeiro um teste que falhe e depois a correção.
3. Se alterar `webui/src`, execute `make frontend` e inclua os arquivos gerados em
   `cmd/manager/web`: eles são incorporados ao binário.
4. Se alterar o README, atualize as duas versões: `README.md` (inglês) e
   `README.pt-BR.md`.
5. Se alterar rotas, ações IPC ou páginas, execute `make docs-generate`.
6. Se alterar dependências, execute `python3 scripts/collect-licenses.py`.
7. Atualize o documento da funcionalidade em `docs/features`.

Antes de enviar:

```bash
make check-contracts
make test
make test-frontend-behavior
make privacy-check
```

Mudanças em nftables também precisam de `make test-nftables`, que aplica as regras
em um namespace de rede isolado, sem tocar no firewall da máquina.

Use apenas dados fictícios em testes, exemplos e capturas: IPs `192.0.2.0/24`,
`198.51.100.0/24` e `203.0.113.0/24`, domínios `example.com`, MACs iniciados em
`02:00`. Vulnerabilidades seguem a [política de segurança](SECURITY.md).

As contribuições são aceitas sob a mesma licença do projeto, a [AGPL-3.0](LICENSE).

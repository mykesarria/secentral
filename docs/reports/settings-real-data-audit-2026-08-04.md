# Auditoria de dados reais da tela Configurações — 2026-08-04

## Resultado

As guias Geral, Serviços, Segurança, Manutenção, Rede e Sistema usam APIs reais.
Não há card, botão ou resultado operacional marcado como concluído apenas no
frontend.

## Correções desta revisão

- cabeçalho deixou de exibir ponto verde constante;
- saúde passou a depender do Manager, Net-Daemon e tabela `inet secentral`;
- versão saiu do template e passou a vir dos metadados do binário;
- arquitetura não inicia mais como `x86_64` antes da resposta da API;
- falhas de API aparecem como indisponíveis, não como dados positivos;
- estado do nftables deixou de usar `nftables.service` e consulta a tabela real;
- componente Manager deixou de receber sucesso incondicional e valida o
  executável em execução;
- componentes antigos de Config com IPs e versões demonstrativas foram
  removidos;
- todos os botões visíveis foram rastreados até endpoints reais.

## Valores estáticos legítimos

Os itens abaixo permanecem no frontend por serem opções ou entradas iniciais,
não telemetria:

- nomes e descrições das guias, perfis e serviços;
- opções de idioma, fuso e modo de operação;
- alvos sugeridos para ping, DNS e traceroute;
- destinos definidos para o teste de conectividade;
- textos explicativos e limites de validação.

Nenhum desses valores é apresentado como resultado já medido.

## Validação

- Go 1.26.5 validado;
- 77 arquivos Go analisados pelo parser;
- `gofmt` limpo;
- testes dos pacotes locais/stdlib aprovados;
- teste de descoberta e fail-fast do instalador aprovado;
- TypeScript e build Vite aprovados;
- runtime do navegador sem CDN aprovado;
- dependências externas do Go não puderam ser baixadas porque o ambiente não
  possui saída DNS para o proxy de módulos.

# Temas SECENTRAL

Esta pasta contém apenas as camadas visuais específicas de tema. Estrutura, conteúdo, rotas e comportamento dos componentes permanecem compartilhados.

## Fontes visuais

- `modern-dark.css` e `modern-light.css`: a fonte visual canônica é `secentral-identidade-visual-fluent-design.html`, na raiz do pacote-fonte. Não criar uma linguagem visual moderna paralela. Quando não houver exemplo literal para um componente real, compor a solução com os tokens, materiais, estados e padrões correlatos já definidos nessa referência.
- `classic-dark.css`: preserva a aparência do frontend estável anterior. A identidade moderna pode fornecer apenas contrato técnico/compatibilidade; não deve modernizar o tema clássico.

## Contrato

- `../theme-contract.css` contém aliases e capacidades compartilhadas, sem paleta específica.
- CSS estrutural e CSS das features devem permanecer neutros em relação a `modern-dark`, `modern-light` e `classic-dark` sempre que tecnicamente possível.
- Overrides específicos pertencem ao arquivo do respectivo tema e devem ser limitados a apresentação.
- A troca de tema não remonta componentes Vue nem altera DOM, conteúdo ou lógica funcional.

## Carregamento

Somente o tema ativo é carregado inicialmente. `theme.ts` carrega outro tema sob demanda em um `<link rel="stylesheet">`, mantém o tema atual até o novo asset terminar de carregar e só então troca `data-theme`. Falhas mantêm o tema anterior e não persistem uma escolha que não pôde ser aplicada.

Os temas inativos não são preloaded nem prefetched.

Como as telas são carregadas por chunks assíncronos, o runtime mantém o `<link>` do tema ativo como a última folha de estilo do documento. Isso impede que CSS visual de uma feature carregada depois restaure materiais do tema anterior. A camada do tema ainda usa seletores pelos `id` reais das páginas nos poucos casos em que a feature possui regras visuais de alta especificidade.

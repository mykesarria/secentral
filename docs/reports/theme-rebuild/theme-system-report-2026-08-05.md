# SECENTRAL — Reconstrução da identidade visual tokenizada

Data: 2026-08-05

## Objetivo

Reconstruir a identidade visual do SECENTRAL a partir do DNA original do projeto e de referências modernas, mantendo a interface escura, técnica e discreta, mas com hierarquia clara, profundidade e ações visualmente reconhecíveis.

A implementação evita:

- azul chapado sem profundidade;
- aparência metálica ou cromada;
- cinza neutro sobre fundo azul;
- excesso de neon;
- botões semelhantes a tags;
- cabeçalhos de tabela no mesmo plano visual das linhas;
- cores semânticas inconsistentes.

## Arquitetura de temas

A identidade visual agora possui quatro camadas:

1. `webui/src/app/theme.ts`
   - controla o tema atual;
   - persiste a escolha em `localStorage`;
   - aplica `data-theme` no elemento `html`;
   - emite o evento `secentral:theme-change`.

2. `webui/src/app/theme-tokens.css`
   - define o contrato completo de tokens;
   - contém os temas `modern-dark` e `classic-dark`;
   - mapeia tokens antigos do projeto para os novos tokens semânticos.

3. `webui/src/app/design-system.css`
   - utiliza somente tokens semânticos para estilizar componentes compartilhados;
   - padroniza botões, superfícies, tabelas, inputs, sidebar, modais, tags e estados.

4. `webui/src/shared/theme/chartTheme.ts`
   - entrega as cores do tema aos gráficos em canvas;
   - elimina paletas fixas em Dashboard e Conexões.

## Temas disponíveis

### Moderno escuro

Tema padrão. Utiliza:

- preto profundo como base;
- superfícies azuladas apenas para criar profundidade;
- azul frio contemporâneo nas ações principais;
- teal, verde, âmbar, vermelho e roxo por significado;
- sombras naturais e iluminação superior suave;
- brilhos restritos a indicadores e elementos operacionais importantes.

### Clássico SECENTRAL

Reinterpreta a paleta original do projeto:

- fundos `#05070d`, `#0a0f1a`, `#0f1623` e `#161f30`;
- identidade azul/índigo original;
- variáveis históricas preservadas pelo contrato de compatibilidade;
- mesmos componentes e mesma estrutura do tema moderno.

O tema clássico não duplica componentes ou páginas. Apenas troca os tokens.

## Preparação para tema claro

Uma futura versão clara precisa implementar o mesmo contrato em:

```css
:root[data-theme='modern-light'] {
  /* mesmos tokens semânticos */
}
```

Nenhuma tela precisará ser reescrita se continuar consumindo os tokens existentes.

## Aparência na Config

Foi criado em `Config → Geral → Aparência`:

- seleção entre tema moderno e clássico;
- persistência local da preferência;
- mudança imediata sem reiniciar o Manager;
- indicação de que o contrato está preparado para tema claro.

A preferência é visual e local ao navegador. Ela não altera configurações privilegiadas nem o banco do sistema.

## Botões

### Principal

- gradiente vertical discreto;
- iluminação superior;
- sombra externa para profundidade;
- sombra interna inferior para sensação tátil;
- hover com elevação de 1 px;
- estado pressionado com redução sutil de escala;
- contraste de texto acima de 4,5:1.

### Padrão

- superfície preto-azulada;
- gradiente discreto;
- borda moderada;
- sombra curta;
- aparência de botão sem competir com a ação principal.

### Ghost

- usado para baixa prioridade;
- fundo quase transparente;
- borda sutil;
- ganha contraste somente no hover.

### Semânticos

- verde: iniciar, ativar e confirmar;
- âmbar: cautela e suspensão;
- vermelho: exclusão, bloqueio e falha;
- azul: ação principal e informação.

## Tags, avisos e status

Tags continuam compactas e planas, sem a profundidade dos botões.

- permitido/ativo: verde;
- bloqueado/falha: vermelho;
- atenção/degradado: âmbar;
- informação: azul;
- administrador: roxo;
- encaminhamento/rede: teal;
- desconhecido: neutro.

As bolinhas de status e seus halos discretos foram preservados para leitura rápida.

## Superfícies, tabelas e gráficos

- página: preto profundo;
- cards: preto com leve temperatura azul;
- cabeçalho de card: plano próprio;
- gráfico: plano mais escuro que o card;
- cabeçalho de tabela: plano distinto das linhas;
- linhas alternadas: diferença tonal mínima;
- hover: azul-petróleo suave;
- bordas: somente apoio de divisão e contraste.

Os gráficos de Dashboard e Conexões agora leem as cores do tema em tempo de execução.

## Sidebar

- fundo preto integrado ao shell;
- item ativo com superfície discreta e linha lateral;
- ícone ativo iluminado sem efeito metálico;
- status online, atenção e offline preservados;
- sem caixas brancas ou contornos neon fortes.

## Compatibilidade e limpeza

As camadas experimentais anteriores foram removidas da árvore ativa e preservadas apenas como referência em:

```text
docs/reference/legacy-visual-layers/
```

Isso impede que CSS antigo volte a sobrescrever o contrato de temas.

## Validações

- TypeScript/Vue: PASS
- Build Vite: PASS
- 487 módulos transformados
- 10 chunks assíncronos de página
- entrypoint: 107,04 KB
- runtime sem CDN: PASS
- verificação de contrato de tema: PASS
- oito pares críticos de contraste: PASS
- troca moderno → clássico → moderno: PASS
- persistência em `localStorage`: PASS
- botões principal e padrão com gradiente e sombra: PASS
- cabeçalho e linhas de tabela em planos diferentes: PASS
- rotas modernas verificadas: 10/10
- rotas clássicas verificadas: 10/10
- exceções JavaScript no navegador: nenhuma
- contratos de backend: PASS
- integridade da Config: PASS

Durante a prévia sem backend ocorreram apenas falhas esperadas nas URLs `/api/`. Os estados de erro e indisponibilidade foram renderizados corretamente.

## Evidências

- `docs/reports/theme-rebuild/modern-theme-contact-sheet.png`
- `docs/reports/theme-rebuild/reference-comparison.png`
- `docs/reports/theme-rebuild/dashboard-updates-modern.png`
- `docs/reports/theme-rebuild/firewall-modern.png`
- `docs/reports/theme-rebuild/firewall-classic.png`
- `docs/reports/theme-rebuild/settings-modern.png`
- `docs/reports/theme-rebuild/theme-switch-qa.json`
- `docs/reports/theme-rebuild/browser-qa-modern.json`
- `docs/reports/theme-rebuild/browser-qa-classic.json`

# SECENTRAL — refinamento visual fosco e atmosférico

## Objetivo

Corrigir a aparência metálica/texturizada da fase anterior sem retirar vida do
sistema. A nova linguagem utiliza luz, sombra, contraste, cor atmosférica e movimento
funcional. Efeitos de brilho mais presentes ficam restritos a pontos operacionais e de
status.

## Implementação

### Camada visual global

Foi criado:

`webui/src/app/visual-refinement.css`

A camada é importada depois do sistema visual principal e consolida:

- superfícies foscas;
- sombras suaves e naturais;
- bordas de baixo contraste;
- iluminação ambiente azul, ciano e violeta muito discreta;
- botões sólidos sem textura;
- campos e seletores sem gradiente;
- tabelas com hierarquia tonal;
- tags compactas sem reflexo interno;
- modais com profundidade, sem halo metálico;
- foco por teclado e redução de movimento.

### Regra para CSS assíncrono

Como cada tela possui um chunk CSS carregado somente ao ser aberta, estilos antigos
podiam sobrescrever a base global. A nova camada possui um bloco de precedência
limitado aos componentes visuais compartilhados. Ele não altera layout, dimensões ou
contratos funcionais.

### Sidebar

- fundo escuro integrado ao shell;
- nenhuma janela branca;
- item ativo sem contorno chamativo;
- destaque por tom, trilho lateral de 2px e ícone mais claro;
- hover sem elevação ou placa metálica;
- indicadores continuam pequenos e funcionais.

### Botões

- fundo sólido;
- leve iluminação de borda superior por sombra;
- sombra curta;
- hover por luminosidade e profundidade;
- clique com pressão discreta;
- sem gradiente, textura, reflexo ou glow permanente.

### Cards, tabelas, campos e gráficos

- superfícies sólidas;
- bordas apenas para separação;
- sombras difusas;
- headers de tabela foscos;
- linhas com hover tonal;
- containers de gráfico sem textura;
- legendas e pontos de status podem manter pequenos brilhos funcionais.

### Pontos focais preservados

- hero do Tetragon;
- action bar do IDS/IPS e status do Suricata;
- preview do Tetragon;
- cabeçalhos operacionais de nftables, DNS, Config, Conexões e Rede, em intensidade
  menor;
- bolinhas de status com respiração suave.

## Telas verificadas em navegador

- Dashboard;
- Firewall;
- NAT;
- Conexões;
- DNS;
- IDS/IPS;
- Tetragon;
- Rede;
- Config;
- Logs.

Também foram abertas e verificadas:

- modal de nova regra de Firewall;
- modal de novo Port Forward;
- foco por teclado;
- status com movimento normal e movimento reduzido;
- Firewall em 1024 x 768;
- Dashboard em 820 x 900.

## Evidências

Capturas e relatórios estão em:

`docs/reports/visual-refinement/`

Arquivos principais:

- `tetragon-comparison.png`;
- `dashboard-r2.png`;
- `firewall-r2.png`;
- `idsips-r2.png`;
- `tetragon-r2.png`;
- `nat-modal.png`;
- `firewall-modal.png`;
- `computed-style-audit-r2.json`;
- `motion-focus-audit.json`.

## Resultado

A interface mantém personalidade, luz e movimento, mas os componentes comuns não
possuem mais acabamento metálico ou texturizado. A leitura visual agora depende de
contraste, superfície, sombra, cor e hierarquia.

# Checklist de validação — Polimento visual Fase 2

## Preparação

1. Compilar e instalar a versão da entrega.
2. Limpar o cache do navegador ou usar uma janela privada.
3. Validar em 1920x1080 e na resolução usada normalmente na administração.
4. Abrir o console do navegador e confirmar ausência de erros durante a navegação.

## Shell e sidebar

- Confirmar que toda a sidebar permanece escura.
- Confirmar ausência de fundo branco em itens inativos, hover e foco.
- Navegar por todas as páginas e verificar o indicador ativo.
- Testar a sidebar com teclado usando Tab e Enter.
- Confirmar que os indicadores Firewall, IDS/IPS e DNS não nascem verdes antes da API responder.

## Firewall

- Confirmar versão real do nftables.
- Confirmar tabela `inet secentral`, backend e modo.
- Conferir contagem de políticas aplicadas e horário da última aplicação.
- Parar o Net-Daemon e confirmar estado indisponível, sem indicador verde.
- Aplicar uma regra e conferir atualização do card.
- Testar filtros, chains, edição, exclusão, confirmação e estados vazios.
- Confirmar que uma falha de conectividade apresenta Modo seguro.

## NAT, DNS e Configurações

- Validar botões, campos, selects, switches e modais.
- Confirmar que o polimento não alterou valores ou chamadas de API.
- Testar estados de carregamento, sucesso, erro e serviço indisponível.
- Navegar repetidamente para confirmar montagem e desmontagem dos chunks.

## Rede

- Revisar Interfaces, Gateways, Rotas, DHCP e Dispositivos.
- Conferir tabelas largas, scroll horizontal e modais.
- Testar adicionar, editar e remover itens permitidos na VM.
- Confirmar que alertas e dependências permanecem legíveis.

## Dashboard e Conexões

- Confirmar dimensões originais dos cards e gráficos.
- Observar atualizações ao vivo sem saltos de layout.
- Testar período personalizado e animação dos filtros.
- Testar inserção/remoção de conexões e estados vazios.
- No gráfico de carga, conferir eixo Y fixo pela quantidade de CPUs lógicas, inclusive com valores baixos e após selecionar outro período.
- No gráfico de DNS, observar um pico seguido de ausência de consultas: as novas amostras devem chegar a zero sem oscilação residual; o pico histórico sai normalmente pela janela de tempo.

### Temperatura do Sistema

- Recompilar e instalar Manager e Net-Daemon: a escolha do sensor ocorre no coletor, não apenas na página.
- Passar o mouse sobre a temperatura para identificar o sensor. Comparar com a mesma leitura de `sensors`, quando disponível, no endpoint que executa o SECENTRAL (não no computador que abre o navegador).
- Observar a leitura em repouso, durante uma carga controlada e após o resfriamento. Valor e barra devem acompanhar as novas amostras; registrar horários e origem do sensor na comparação.
- O coletor prioriza sensores da CPU identificados por nome e usa a maior temperatura válida dessa prioridade. Leituras genéricas de ACPI, disco e Wi-Fi não substituem a temperatura da CPU. Em AMD, preferir Tdie/CCD quando disponíveis; Tctl fica identificado como alternativa.
- Na ausência de sensor válido, inclusive em VMs sem sensor exposto, confirmar `N/A` e barra vazia, sem manter o último valor. Um zero realmente medido deve aparecer como `0°C`.
- Ao inspecionar `/api/metrics`, conferir `cpu_temp`, `cpu_temp_available` e `cpu_temp_source`. A identificação não deve depender de índices fixos como `hwmon0` ou `thermal_zone0`, que podem mudar no boot.

Referências do kernel: [sensores Intel](https://docs.kernel.org/hwmon/coretemp.html), [sensores AMD e Tctl/Tdie](https://docs.kernel.org/hwmon/k10temp.html) e [interface hwmon](https://docs.kernel.org/hwmon/sysfs-interface.html).

## Movimento e acessibilidade

- Ativar “reduzir movimento” no sistema operacional e recarregar a página.
- Confirmar que transições deixam de se deslocar ou ficam instantâneas.
- Validar foco visível em botões, abas, campos e navegação.
- Conferir contraste de textos secundários e badges no monitor real.

## Responsividade

- Testar aproximadamente 1366x768, 1024x768 e largura estreita do navegador.
- Confirmar que toolbars quebram linha sem sobreposição.
- Confirmar que modais não ultrapassam a altura útil.
- Confirmar que tabelas usam scroll em vez de cortar ações.

## Retorno esperado

Para cada tela, registrar:

- comportamento correto;
- diferença visual encontrada;
- botão ou fluxo com erro;
- captura de tela;
- trecho do console ou journal quando houver falha.

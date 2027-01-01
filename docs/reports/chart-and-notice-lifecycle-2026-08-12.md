# Gráficos ao vivo e ciclo de avisos — 2026-08-12

## Objetivo

Preservar o comportamento visual contínuo dos gráficos do Dashboard e impedir que avisos informativos produzidos por operações se acumulem permanentemente nas telas.

## Gráficos

A telemetria bruta continua sendo a fonte de verdade e não é alterada. A série ao vivo usa duas etapas exponenciais em cascata, com constante de tempo derivada da cadência observada das amostras. Como cada etapa é uma interpolação convexa, a apresentação não introduz overshoot acima do maior valor real nem undershoot abaixo do menor. A segunda etapa evita a quebra brusca de inclinação na chegada de uma nova amostra. O Chart.js permanece em interpolação cúbica monotônica e o blur visual foi reduzido para preservar a forma de picos reais.

## Avisos

Respostas bem-sucedidas de operações mutáveis que retornam `warning` ou `warnings` são encaminhadas ao centro global de avisos. O centro agrupa uma operação em um único bloco, mantém os detalhes recolhidos por padrão, oferece fechamento manual e expira em 45 segundos (faixa contratual de 30 a 60 segundos).

Erros de comunicação, indisponibilidade de módulos, falhas de serviço e demais condições de saúde atuais não usam esse mecanismo e continuam persistentes até a condição ser resolvida.

No IDS/IPS, avisos históricos de atualização de fontes deixaram de ser reincorporados ao `overview`. Falhas específicas continuam disponíveis no card da respectiva fonte, enquanto os avisos da operação aparecem temporariamente no centro global.

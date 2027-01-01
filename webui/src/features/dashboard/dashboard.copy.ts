// Base PT-BR dictionary for Dashboard-owned copy. Keeping product text outside
// the template makes a future locale provider a data-source change instead of
// a markup rewrite.
export const dashboardCopy = Object.freeze({
  controls: {
    period: 'Período do Dashboard',
    layout: 'Layout',
  },
  layout: {
    compact: 'Compacto',
    mixed: 'Visualização Mista',
  },
  system: {
    title: 'Informações do Sistema',
    cpuUsage: 'Uso da CPU',
    temperature: 'Temperatura do Sistema',
    temperatureCurrent: 'Temperatura atual da CPU',
    temperatureWaiting: 'Aguardando leitura da temperatura.',
    temperatureUnavailable: 'Sensor de temperatura da CPU indisponível.',
    memoryUsage: 'Uso de RAM',
    diskUsage: 'Uso de Disco (/)',
    uptime: 'Tempo em atividade',
  },
  dns: {
    statistics: 'Estatísticas do DNS',
  },
})

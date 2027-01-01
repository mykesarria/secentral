export interface ChartTheme {
  primary: string
  primaryFill: string
  primaryBurstFill: string
  secondary: string
  secondaryFill: string
  secondaryBurstFill: string
  tertiary: string
  tertiaryFill: string
  tertiaryBurstFill: string
  success: string
  successFill: string
  warning: string
  warningFill: string
  warningBurstFill: string
  danger: string
  dangerFill: string
  pink: string
  neutral: string
  grid: string
  tick: string
  tooltip: string
  tooltipLine: string
  tooltipTitle: string
  tooltipBody: string
}

function css(name: string, fallback: string): string {
  if (typeof document === 'undefined') return fallback
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback
}

export function getChartTheme(): ChartTheme {
  return {
    primary: css('--chart-primary', '#5f8fff'),
    primaryFill: css('--chart-primary-fill', 'rgba(95,143,255,.13)'),
    primaryBurstFill: css('--chart-primary-burst-fill', 'rgba(95,143,255,.22)'),
    secondary: css('--chart-secondary', '#37c1c5'),
    secondaryFill: css('--chart-secondary-fill', 'rgba(55,193,197,.11)'),
    secondaryBurstFill: css('--chart-secondary-burst-fill', 'rgba(55,193,197,.20)'),
    tertiary: css('--chart-tertiary', '#9b85f5'),
    tertiaryFill: css('--chart-tertiary-fill', 'rgba(155,133,245,.1)'),
    tertiaryBurstFill: css('--chart-tertiary-burst-fill', 'rgba(155,133,245,.19)'),
    success: css('--chart-success', '#41c68b'),
    successFill: css('--chart-success-fill', 'rgba(65,198,139,.1)'),
    warning: css('--chart-warning', '#e1aa47'),
    warningFill: css('--chart-warning-fill', 'rgba(225,170,71,.1)'),
    warningBurstFill: css('--chart-warning-burst-fill', 'rgba(225,170,71,.20)'),
    danger: css('--chart-danger', '#ed6579'),
    dangerFill: css('--chart-danger-fill', 'rgba(237,101,121,.11)'),
    pink: css('--chart-pink', '#dd70b7'),
    neutral: css('--chart-neutral', '#6f7d8e'),
    grid: css('--chart-grid', 'rgba(174,193,217,.07)'),
    tick: css('--chart-tick', '#687586'),
    tooltip: css('--chart-tooltip', 'rgba(9,13,19,.97)'),
    tooltipLine: css('--chart-tooltip-line', 'rgba(143,166,201,.2)'),
    tooltipTitle: css('--chart-tooltip-title', '#eff5fc'),
    tooltipBody: css('--chart-tooltip-body', '#a3b0bf'),
  }
}

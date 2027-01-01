export interface FloatingPanelOptions {
  gap?: number
  minWidth?: number
  preferredMaxHeight?: number
  viewportMargin?: number
}

export interface FloatingPanelPosition {
  left: number
  top: number
  width: number
  maxHeight: number
  placement: 'top' | 'bottom'
}

function clamp(value: number, minimum: number, maximum: number): number {
  return Math.min(Math.max(value, minimum), maximum)
}

export function positionFloatingPanel(
  trigger: HTMLElement,
  panel: HTMLElement,
  options: FloatingPanelOptions = {},
): FloatingPanelPosition {
  const gap = options.gap ?? 6
  const viewportMargin = options.viewportMargin ?? 8
  const preferredMaxHeight = options.preferredMaxHeight ?? 320
  const triggerRect = trigger.getBoundingClientRect()
  const viewportWidth = document.documentElement.clientWidth
  const viewportHeight = document.documentElement.clientHeight
  const availableBelow =
    viewportHeight - triggerRect.bottom - gap - viewportMargin
  const availableAbove = triggerRect.top - gap - viewportMargin
  const placement =
    availableBelow < Math.min(180, preferredMaxHeight) &&
    availableAbove > availableBelow
      ? 'top'
      : 'bottom'
  const availableHeight =
    placement === 'bottom' ? availableBelow : availableAbove
  const maxHeight = Math.max(120, Math.min(preferredMaxHeight, availableHeight))
  const requestedWidth = Math.max(
    triggerRect.width,
    options.minWidth ?? triggerRect.width,
  )
  const width = Math.min(requestedWidth, viewportWidth - viewportMargin * 2)
  const left = clamp(
    triggerRect.left,
    viewportMargin,
    Math.max(viewportMargin, viewportWidth - width - viewportMargin),
  )

  const panelHeight = Math.min(panel.scrollHeight, maxHeight)
  const top =
    placement === 'bottom'
      ? triggerRect.bottom + gap
      : Math.max(viewportMargin, triggerRect.top - gap - panelHeight)

  return {
    left,
    top,
    width,
    maxHeight,
    placement,
  }
}

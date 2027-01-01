export type UiSelectValue = string | number

export interface UiSelectOption {
  value: UiSelectValue
  label: string
  description?: string
  disabled?: boolean
}

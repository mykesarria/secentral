// Spreadsheet applications interpret cells beginning with these characters as
// formulas, even when the CSV field is quoted. Network-derived labels and log
// messages must therefore be made inert before an operator opens an export.
const spreadsheetFormula = /^[\t\r\n ]*[=+\-@]/

export function csvCell(value: unknown): string {
  const raw = String(value ?? '')
  const safe = spreadsheetFormula.test(raw) ? `'${raw}` : raw
  return `"${safe.replaceAll('"', '""')}"`
}

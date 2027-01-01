#!/usr/bin/env node

import { readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const webuiRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..')
const source = (relativePath) => readFileSync(path.join(webuiRoot, relativePath), 'utf8')
const require = (condition, message) => {
  if (!condition) throw new Error(message)
}

const csv = source('src/shared/utils/csv.ts')
require(csv.includes('const spreadsheetFormula = /^[\\t\\r\\n ]*[=+\\-@]/'),
  'CSV cells no longer detect spreadsheet formula prefixes after whitespace')
require(csv.includes("const safe = spreadsheetFormula.test(raw) ? `'${raw}` : raw"),
  'CSV formula-like cells are not neutralized with a text prefix')
require(csv.includes("safe.replaceAll('\"', '\"\"')"),
  'CSV quotes are no longer escaped after formula neutralization')

const connections = source('src/features/connections/connections.utils.ts')
const ids = source('src/features/ids-ips/useIdsIps.ts')
const audit = source('src/features/logs/useLogs.ts')
require(connections.includes("export { csvCell } from '@/shared/utils/csv'"),
  'Connections CSV export bypasses the shared spreadsheet-safe encoder')
require(ids.includes("import { csvCell } from '@/shared/utils/csv'") && ids.includes('.map(csvCell).join'),
  'IDS CSV export bypasses the shared spreadsheet-safe encoder')
require(audit.includes("import { csvCell } from '@/shared/utils/csv'") && audit.includes('.map(csvCell).join'),
  'Audit CSV export bypasses the shared spreadsheet-safe encoder')

console.log('PASS: all operator CSV exports neutralize spreadsheet formulas from untrusted telemetry')

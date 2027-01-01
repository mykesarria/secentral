#!/usr/bin/env node

import { spawnSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const directory = path.dirname(fileURLToPath(import.meta.url))
const requireBrowser = process.argv.includes('--require-browser')
const commands = [
  ['check-functional-contracts.mjs'],
  ['check-connections-identity.mjs'],
  ['check-audit-presentation.mjs'],
  ['check-csv-export-security.mjs'],
  ['run-browser-tests.mjs', ...(requireBrowser ? ['--require-browser'] : [])],
]

let failed = 0
for (const args of commands) {
  const result = spawnSync(process.execPath, args.map((arg, index) => index === 0 ? path.join(directory, arg) : arg), {
    stdio: 'inherit',
    env: process.env,
  })
  if (result.status !== 0) failed++
}

if (failed) {
  console.error(`Frontend functional suite failed in ${failed}/${commands.length} stage(s).`)
  process.exitCode = 1
} else {
  console.log('Frontend functional suite passed.')
}

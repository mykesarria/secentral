const LOWER = 'abcdefghijkmnopqrstuvwxyz'
const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
const DIGITS = '23456789'
const SYMBOLS = '!@#$%&*+-_=?'
const ALL = LOWER + UPPER + DIGITS + SYMBOLS
const UINT32_RANGE = 0x1_0000_0000

function secureIndex(max: number): number {
  if (!Number.isInteger(max) || max < 1) throw new Error('invalid password alphabet')
  if (!globalThis.crypto?.getRandomValues) throw new Error('secure random generator unavailable')

  const limit = Math.floor(UINT32_RANGE / max) * max
  const sample = new Uint32Array(1)
  do {
    globalThis.crypto.getRandomValues(sample)
  } while (sample[0] >= limit)
  return sample[0] % max
}

function pick(alphabet: string): string {
  return alphabet[secureIndex(alphabet.length)]
}

export function generateTemporaryPassword(length = 20): string {
  if (!Number.isInteger(length) || length < 12 || length > 72) {
    throw new Error('temporary password length must be between 12 and 72 bytes-compatible characters')
  }

  const chars = [pick(LOWER), pick(UPPER), pick(DIGITS), pick(SYMBOLS)]
  while (chars.length < length) chars.push(pick(ALL))

  for (let index = chars.length - 1; index > 0; index--) {
    const target = secureIndex(index + 1)
    const current = chars[index]
    chars[index] = chars[target]
    chars[target] = current
  }
  return chars.join('')
}

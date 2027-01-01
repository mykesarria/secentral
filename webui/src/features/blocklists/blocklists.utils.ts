import type { Blocklist } from './types'

export function timeAgo(value: string): string {
  const timestamp = new Date(value).getTime()
  if (!Number.isFinite(timestamp)) return ''

  const minutes = Math.max(
    0,
    Math.floor((Date.now() - timestamp) / 60_000),
  )
  if (minutes < 1) return 'agora'
  if (minutes < 60) return `há ${minutes}m`

  const hours = Math.floor(minutes / 60)
  if (hours < 24) return `há ${hours}h`
  return `há ${Math.floor(hours / 24)}d`
}

export function blocklistMatchesSearch(
  blocklist: Blocklist,
  search: string,
): boolean {
  const query = search.trim().toLocaleLowerCase('pt-BR')
  if (!query) return true
  return [
    blocklist.name,
    blocklist.url,
    blocklist.description,
    blocklist.format,
  ].some((value) => value.toLocaleLowerCase('pt-BR').includes(query))
}

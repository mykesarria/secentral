export type BlocklistCategory = 'dns' | 'ip'

export interface Blocklist {
  id: string
  name: string
  url: string
  description: string
  category: BlocklistCategory
  format: string
  enabled: boolean
  lastFetched: string
  entryCount: number
}

export interface CreateBlocklistPayload {
  name: string
  url: string
  category: BlocklistCategory
  format: string
}

export interface BlocklistApplySummary {
  ipCIDRs: number
  ipv4CIDRs: number
  ipv6CIDRs: number
  skippedProtected: number
  warnings: string[]
}

// Shape of report.Report as serialized by Go (kept local so the UI does not
// depend on how the bindings are generated).

export interface Finding {
  id: string
  severity: string
  component: string
  summary?: string
  fixed_version?: string
  references?: string[]
  aliases?: string[]
  known_exploited?: boolean
  public_exploit?: boolean
  epss?: number
}

export interface Component {
  name: string
  version: string
  ecosystem: string
  purl: string
  sources?: string[]
  installed?: boolean
  repo?: string
}

export interface Warning {
  component: string
  reason: string
}

export interface Report {
  config?: string
  tool?: string
  sbom: { components: Component[] | null } | null
  findings: Finding[] | null
  warnings?: Warning[]
}

// One component row inside a group, with its findings and triage rank.
export interface GroupRow {
  c: Component
  fs: Finding[]
  rank: number
}

// One ecosystem group: the rows plus the derived triage numbers.
export interface Group {
  eco: string
  list: GroupRow[]
  vuln: number
  na: number
  rank: number
  sev: string | null
}

export const RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 }

export const COLOR: Record<string, string> = {
  critical: 'var(--danger)',
  high: 'var(--sev-high)',
  medium: 'var(--sev-medium)',
  low: 'var(--sev-low)',
}

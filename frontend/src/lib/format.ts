// Presentation helpers for the findings table: severity math, version
// comparison and the per-row advice line.
import type { CSSProperties } from 'react'
import { RANK } from '../types'
import type { Component, Finding } from '../types'

// MAX_ADVISORIES keeps one component to a readable row; the rest are counted
// ("+23 more"). Triaging 28 advisories inline is not a thing anyone does.
export const MAX_ADVISORIES = 5

// actionBtn: the small buttons on the advice row; spacing comes from the
// flex row that hosts them.
export const actionBtn: CSSProperties = {
  border: '1px solid var(--input-border)',
  background: 'var(--input-bg)',
  color: 'var(--body-text)',
  borderRadius: 6,
  cursor: 'pointer',
  fontSize: 11,
  padding: '2px 8px',
}

export function isCovered(c: Component): boolean {
  // VS Code extensions carry a generic purl but ARE audited: OSV knows them
  // by Marketplace id under the VSCode ecosystem.
  return c.ecosystem === 'vscode' || !c.purl.startsWith('pkg:generic/')
}

// shorten keeps one advisory to one readable line: OSV falls back to the full
// CVE description when a record has no summary, and those run to paragraphs.
export function shorten(s: string, n = 160): string {
  const t = s.replace(/\s+/g, ' ').trim()
  return t.length > n ? `${t.slice(0, n).trimEnd()}…` : t
}

// advisoryURL points at the advisory itself: OSV's page is canonical for every
// id it serves (GHSA, GO-, MAL-, UBUNTU-CVE), and its first reference is where
// the fix usually lives.
export function advisoryURL(f: Finding): string {
  // MAL entries (malicious packages) list the campaign write-up first (a
  // researcher's blog, an EDR vendor page): not the vulnerability. The OSV
  // record is, and it works for every id OSV serves.
  if (f.id.startsWith('MAL-')) return `https://osv.dev/vulnerability/${f.id}`
  return f.references?.[0] ?? `https://osv.dev/vulnerability/${f.id}`
}

export function topSeverity(fs: Finding[]): string | null {
  let best: string | null = null
  for (const f of fs) {
    if (best === null || (RANK[f.severity] ?? 0) > (RANK[best] ?? 0)) best = f.severity
  }
  return best
}

// severityCounts: how many findings of each severity, worst first. One line
// per severity in the cell beats "38 critical", which reads as 38 criticals.
export function severityCounts(fs: Finding[]): { sev: string; n: number }[] {
  const out: { sev: string; n: number }[] = []
  for (const s of ['critical', 'high', 'medium', 'low']) {
    const n = fs.filter((f) => f.severity === s).length
    if (n > 0) out.push({ sev: s, n })
  }
  return out
}

function compareVersions(a: string, b: string): number {
  const pa = a.replace(/^v/, '').split('.').map((x) => parseInt(x, 10) || 0)
  const pb = b.replace(/^v/, '').split('.').map((x) => parseInt(x, 10) || 0)
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0)
    if (d !== 0) return d
  }
  return 0
}

// bestFixed: the greatest "fixed in" version among the row's findings —
// upgrading to it clears every advisory that declared one.
export function bestFixed(fs: Finding[]): string | null {
  let best: string | null = null
  for (const f of fs) {
    if (!f.fixed_version) continue
    if (!best || compareVersions(f.fixed_version, best) > 0) best = f.fixed_version
  }
  return best
}

function basename(p: string): string {
  return p.split(/[\\/]/).pop() ?? p
}

// updatable: ecosystems where the collector queried the manager itself, so
// the manager provably owns the component and its CLI is on PATH — the
// update command runs with near-certainty. go and vscode are excluded: how
// a Go binary was built (go install vs release download) and whether the
// `code` CLI is on PATH are unknown, so those get "Update manually".
const UPDATABLE = new Set(['npm', 'pnpm', 'bun', 'cargo', 'pip', 'uv', 'gem', 'composer', 'dotnet', 'mise'])

export function updatable(c: Component): boolean {
  return UPDATABLE.has(c.ecosystem)
}

// manualURL: where to look for the update by hand when we cannot run a
// command with confidence.
export function manualURL(c: Component): string | null {
  if (c.ecosystem === 'go' && c.repo) return 'https://pkg.go.dev/' + c.repo
  if (c.ecosystem === 'vscode') return 'https://marketplace.visualstudio.com/items?itemName=' + c.name
  return null
}

// advice: one actionable line per component row. Go modules are embedded in
// the tool binary, so the fix is updating the TOOL, not the module. All-mal
// VS Code extensions have no fix version: uninstall.
export function advice(r: { c: Component; fs: Finding[] }): string | null {
  if (r.c.ecosystem === 'vscode' && r.fs.length > 0 && r.fs.every((f) => f.id.startsWith('MAL-'))) {
    return 'uninstall this extension (known malicious)'
  }
  const fix = bestFixed(r.fs)
  if (r.c.ecosystem === 'go') {
    const tool = r.c.sources?.length ? basename(r.c.sources[0]) : null
    if (tool && fix) return `update ${tool} manually (fixed in ≥ ${fix})`
    if (tool) return `no fixed version exists upstream: it ships inside ${tool}: removing ${tool} is the only remediation`
  }
  if (r.c.ecosystem === 'vscode') return fix ? `update the extension (fixed in ≥ ${fix})` : 'update the extension'
  if (fix) return `upgrade ${r.c.name} to ≥ ${fix}`
  return `no fixed version exists upstream — uninstalling ${r.c.name} is the only mitigation`
}

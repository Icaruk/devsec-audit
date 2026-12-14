import { useEffect, useMemo, useRef, useState } from 'react'
import { MOCK, onProgress, runScan as runScanMockOrReal, version as getVersion, type ProgressUpdate } from './api'
import { RANK } from './types'
import type { Finding, GroupRow, Report } from './types'
import { isCovered, topSeverity } from './lib/format'
import { ConfigView } from './components/ConfigView'
import { ScanProgress } from './components/ScanProgress'
import { SummaryBar } from './components/SummaryBar'
import { ControlsRow, type Filter } from './components/ControlsRow'
import { GroupSection } from './components/GroupSection'
import { Sidebar } from './components/Sidebar'
import { chip, muted, panel } from './ui'

function NavButton(props: { active: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      onClick={props.onClick}
      style={{
        padding: '6px 14px',
        borderRadius: 6,
        border: 'none',
        cursor: 'pointer',
        background: props.active ? 'var(--row-soft)' : 'transparent',
        color: props.active ? 'var(--bright)' : 'var(--soft)',
        fontWeight: props.active ? 600 : 400,
      }}
    >
      {props.children}
    </button>
  )
}

function App() {
  const [view, setView] = useState<'home' | 'config'>(MOCK && window.location.hash === '#config' ? 'config' : 'home')
  const [status, setStatus] = useState<'idle' | 'running' | 'error'>('idle')
  const [error, setError] = useState('')
  const [lastScan, setLastScan] = useState('')
  const [report, setReport] = useState<Report | null>(null)
  const [filter, setFilter] = useState<Filter>('all')
  const [query, setQuery] = useState('')
  // Config: empty = same discovery as the CLI. The Config view edits it; the
  // Scan button here runs against it.
  const [cfgPath, setCfgPath] = useState('')
  const [appVersion, setAppVersion] = useState('')
  const [progress, setProgress] = useState<ProgressUpdate[]>([])
  // Collapsible sections + the scrollspy index that tracks the visible
  // section. Key present = expanded, so the default is ALL collapsed: a triage
  // report opens on the summary row of each ecosystem, not 800 table rows.
  const [open, setOpen] = useState<Record<string, boolean>>({})
  const [activeEco, setActiveEco] = useState('')
  const sectionRefs = useRef<Record<string, HTMLElement | null>>({})
  const indexRef = useRef<HTMLElement | null>(null)

  const running = status === 'running'

  // One progress listener for the whole app: the checklist state is a list of
  // stage/item transitions, updated in place when an item re-reports.
  useEffect(() => {
    onProgress((p) => {
      if (!p.item) return
      setProgress((prev) => {
        const i = prev.findIndex((x) => x.stage === p.stage && x.item === p.item)
        if (i >= 0) {
          const next = prev.slice()
          next[i] = p
          return next
        }
        return [...prev, p]
      })
    })
  }, [])

  const run = async () => {
    setStatus('running')
    setError('')
    setProgress([])
    try {
      const rep: any = await runScanMockOrReal(cfgPath.trim())
      setReport(rep)
      setLastScan(new Date().toLocaleTimeString())
      setStatus('idle')
    } catch (err) {
      setError(String(err))
      setStatus('error')
    }
  }

  // In mock mode there is nothing real to wait for, so populate on load: a
  // plain-browser preview (and a screenshot) shows data without a click.
  useEffect(() => {
    if (MOCK) void run()
    getVersion().then(setAppVersion).catch(() => setAppVersion(''))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  // Components grouped by ecosystem, each with its findings. "Source" of a
  // component is the ecosystem it came from (npm, vscode, ...).
  const groups = useMemo(() => {
    const comps = report?.sbom?.components ?? []
    const finds = report?.findings ?? []
    const byPurl = new Map<string, Finding[]>()
    for (const f of finds) {
      const list = byPurl.get(f.component) ?? []
      list.push(f)
      byPurl.set(f.component, list)
    }
    const q = query.trim().toLowerCase()
    const byEco = new Map<string, GroupRow[]>()
    for (const c of comps) {
      const fs = byPurl.get(c.purl) ?? []
      if (filter === 'vuln' && fs.length === 0) continue
      if (filter === 'orphan' && c.installed !== false) continue
      if (q && !`${c.name} ${c.version} ${c.purl}`.toLowerCase().includes(q)) continue
      const list = byEco.get(c.ecosystem) ?? []
      list.push({ c, fs, rank: RANK[topSeverity(fs) ?? ''] ?? -1 })
      byEco.set(c.ecosystem, list)
    }
    return [...byEco.entries()]
      .map(([eco, list]) => {
        const worst = list
          .flatMap((r) => r.fs)
          .reduce<Finding | null>((x, f) => (!x || (RANK[f.severity] ?? 0) > (RANK[x.severity] ?? 0) ? f : x), null)
        return {
          eco,
          list: list.sort((a, b) => b.rank - a.rank || b.fs.length - a.fs.length || a.c.name.localeCompare(b.c.name)),
          vuln: list.filter((r) => r.fs.length > 0).length,
          // Generic purls with no OSV answer (winget, scoop, mise,
          // browsers) are "unknown", never a clean bill of health.
          // VS Code extensions are audited despite their generic purl.
          na: list.filter((r) => !isCovered(r.c)).length,
          rank: worst ? RANK[worst.severity] ?? 0 : -1,
          sev: worst?.severity ?? null,
        }
      })
      // Worst severity first, then how many: this is a triage report, not a
      // directory. A group of 28 medium CVEs must not hide a lone critical.
      .sort((a, b) => b.rank - a.rank || b.vuln - a.vuln || a.eco.localeCompare(b.eco))
  }, [report, filter, query])

  // Sliding window of 5: the active section + 2 above + 2 below.
  const indexWindow = useMemo(() => {
    const idx = groups.findIndex((g) => g.eco === activeEco)
    const start = idx < 0 ? 0 : Math.max(0, Math.min(idx - 2, groups.length - 5))
    return { start, items: groups.slice(start, start + 5) }
  }, [groups, activeEco])

  // Scrollspy: the index follows the section under the header.
  useEffect(() => {
    const onScroll = () => {
      let current = ''
      for (const g of groups) {
        const el = sectionRefs.current[g.eco]
        if (el && el.getBoundingClientRect().top <= 110) current = g.eco
      }
      setActiveEco(current || groups[0]?.eco || '')
    }
    window.addEventListener('scroll', onScroll, { passive: true })
    window.addEventListener('resize', onScroll)
    onScroll()
    return () => {
      window.removeEventListener('scroll', onScroll)
      window.removeEventListener('resize', onScroll)
    }
  }, [groups])

  // The index scrolls the page 3x faster while hovered.
  useEffect(() => {
    const el = indexRef.current
    if (!el) return
    const onWheel = (e: WheelEvent) => {
      e.preventDefault()
      window.scrollBy({ top: e.deltaY * 3 })
    }
    el.addEventListener('wheel', onWheel, { passive: false })
    return () => el.removeEventListener('wheel', onWheel)
  }, [report])

  // The window opens at 35% of the screen width, where the sticky index would
  // eat a fifth of the space: hide it when the viewport is narrow.
  const [narrow, setNarrow] = useState(false)
  useEffect(() => {
    const onResize = () => setNarrow(window.innerWidth < 820)
    window.addEventListener('resize', onResize)
    onResize()
    return () => window.removeEventListener('resize', onResize)
  }, [])

  const scrollToEco = (eco: string) => {
    sectionRefs.current[eco]?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }

  const empty = report !== null && groups.length === 0
  // The expand/collapse buttons double as state indicators: highlighted when
  // the report is already in that state, plain when mixed (or nothing).
  const allOpen = groups.length > 0 && groups.every((g) => open[g.eco])
  const allClosed = groups.length > 0 && groups.every((g) => !open[g.eco])
  const warnByPurl = useMemo(
    () => new Map((report?.warnings ?? []).map((w) => [w.component, w.reason])),
    [report],
  )

  return (
    <div style={{ minHeight: '100vh', display: 'flex', flexDirection: 'column', color: 'var(--body-text)', fontFamily: 'system-ui, sans-serif' }}>
      <header
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: 10,
          padding: '12px 24px',
          borderBottom: '1px solid var(--panel-border)',
          background: 'var(--header-bg)',
          backdropFilter: 'blur(8px)',
          position: 'sticky',
          top: 0,
          zIndex: 2,
        }}
      >
        <img src="/icon.svg" alt="" width={24} height={24} />
        <span style={{ fontWeight: 700 }}>devsec-audit</span>
        {appVersion && (
          <span style={{ ...muted, fontSize: 12, border: '1px solid var(--input-border)', borderRadius: 10, padding: '0 8px' }}>
            v{appVersion}
          </span>
        )}
        {MOCK && <span style={{ ...muted, fontSize: 12 }}>(mock data)</span>}
        <nav style={{ marginLeft: 'auto', display: 'flex', gap: 4 }}>
          <NavButton active={view === 'home'} onClick={() => setView('home')}>
            Home
          </NavButton>
          <NavButton active={view === 'config'} onClick={() => setView('config')}>
            Config
          </NavButton>
        </nav>
      </header>

      <main style={{ width: '100%', maxWidth: 1120, margin: '0 auto', padding: 24, boxSizing: 'border-box', flex: 1 }}>
        {view === 'config' ? (
          <ConfigView cfgPath={cfgPath} onCfgPath={setCfgPath} onBack={() => setView('home')} />
        ) : (
          <div style={{ display: 'flex', gap: 16, alignItems: 'flex-start' }}>
            <div style={{ flex: 1, minWidth: 0 }}>
              <section style={{ display: 'flex', alignItems: 'flex-end', gap: 16, flexWrap: 'wrap', marginBottom: 20 }}>
                <div>
                  <h1 style={{ margin: 0, fontSize: 22 }}>Scan this machine</h1>
                  <p style={{ margin: '4px 0 0', color: 'var(--soft)' }}>
                    Installed packages, extensions and tools. Read-only. Audited against{' '}
                    <span style={chip}>OSV</span>
                    <span style={{ marginLeft: 8, fontSize: 12 }}>
                      . Change it in{' '}
                      <span
                        style={{ textDecoration: 'underline', textUnderlineOffset: 3, cursor: 'pointer' }}
                        onClick={() => setView('config')}
                      >
                        Config
                      </span>
                    </span>
                  </p>
                </div>
                <div style={{ marginLeft: 'auto', display: 'flex', alignItems: 'center', gap: 12 }}>
                  {running && <span style={muted}>Scanning…</span>}
                  {status === 'error' && <span style={{ color: 'var(--danger)', maxWidth: 420 }}>{error}</span>}
                  {!running && lastScan && <span style={{ ...muted, fontSize: 13 }}>last scan {lastScan}</span>}
                  <button
                    style={{
                      padding: '8px 20px',
                      background: 'var(--primary)',
                      color: '#fff',
                      border: 'none',
                      borderRadius: 6,
                      fontWeight: 600,
                      cursor: 'pointer',
                      opacity: running ? 0.6 : 1,
                    }}
                    onClick={run}
                    disabled={running}
                  >
                    Scan
                  </button>
                </div>
              </section>

              {running && progress.length > 0 && <ScanProgress progress={progress} />}

              {!report && !running && (
                <section style={{ ...panel, borderStyle: 'dashed', padding: 24, textAlign: 'center', color: 'var(--soft)' }}>
                  Nothing scanned yet. The scan reads what is installed and asks OSV about it; nothing is uploaded.
                </section>
              )}

              {report && (
                <>
                  <SummaryBar report={report} />
                  <ControlsRow
                    filter={filter}
                    onFilter={setFilter}
                    query={query}
                    onQuery={setQuery}
                    allOpen={allOpen}
                    allClosed={allClosed}
                    onExpandAll={() => setOpen(Object.fromEntries(groups.map((g) => [g.eco, true])))}
                    onCollapseAll={() => setOpen({})}
                  />

                  {empty && <p style={{ color: 'var(--soft)' }}>Nothing matches this filter.</p>}

                  {groups.map((g) => (
                    <GroupSection
                      key={g.eco}
                      g={g}
                      open={!!open[g.eco]}
                      onToggle={() => setOpen((prev) => ({ ...prev, [g.eco]: !prev[g.eco] }))}
                      warnByPurl={warnByPurl}
                      setSectionRef={(eco, el) => { sectionRefs.current[eco] = el }}
                    />
                  ))}
                </>
              )}
            </div>

            {!narrow && report && groups.length > 1 && (
              <Sidebar
                groups={groups}
                indexWindow={indexWindow}
                activeEco={activeEco}
                indexRef={indexRef}
                onNavigate={scrollToEco}
              />
            )}
          </div>
        )}
      </main>
    </div>
  )
}

export default App

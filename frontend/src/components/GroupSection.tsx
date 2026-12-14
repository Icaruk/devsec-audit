import { useState } from 'react'
import { COLOR, RANK } from '../types'
import { MAX_ADVISORIES, advisoryURL, advice, bestFixed, isCovered, severityCounts, updatable, manualURL, shorten } from '../lib/format'
import type { Group, GroupRow } from '../types'
import { deleteFolder, openExternal, uninstallBinary, updateComponent, copyText } from '../api'
import { btn, panel, td, th } from '../ui'

// One ecosystem section: collapsible header, the triage table, and the
// per-component action rows.
export function GroupSection(props: {
  g: Group
  open: boolean
  onToggle: () => void
  warnByPurl: Map<string, string>
  setSectionRef: (eco: string, el: HTMLElement | null) => void
}) {
  const { g, warnByPurl } = props
  const unverified = g.list.filter((r) => warnByPurl.has(r.c.purl)).length
  return (
    <section
      ref={(el) => props.setSectionRef(g.eco, el)}
      style={{ ...panel, marginBottom: 16, scrollMarginTop: 84 }}
    >
      <h2
        onClick={props.onToggle}
        title={props.open ? 'Collapse' : 'Expand'}
        style={{ margin: 0, padding: '10px 14px', fontSize: 15, display: 'flex', gap: 10, alignItems: 'baseline', cursor: 'pointer', userSelect: 'none' }}
      >
        <span style={{ color: 'var(--soft)', width: 10 }}>{props.open ? '▾' : '▸'}</span>
        {g.eco}
        {/* "49 of 442" reads in the color of the worst finding in the section; the rest stays muted. */}
        <span style={{ fontWeight: 400, fontSize: 13, color: (g.sev && COLOR[g.sev]) || 'var(--soft)' }}>
          {g.vuln} of {g.list.length} vulnerable
        </span>
        {g.na > 0 && (
          <span style={{ color: 'var(--soft)', fontWeight: 400, fontSize: 13 }}> · {g.na} not audited</span>
        )}
        {unverified > 0 && (
          <span style={{ color: 'var(--warn-amber)', fontWeight: 400, fontSize: 13 }}> · {unverified} unverified</span>
        )}
      </h2>
      {props.open && (
        <>
          {g.na > 0 && (
            <p style={{ margin: '2px 14px 10px', fontSize: 13, color: 'var(--soft)' }}>
              <b>{g.na} not audited:</b> no advisory source covers them. Their purl is{' '}
              <code>pkg:generic/…</code> (winget/scoop apps, mise tools, browsers), and OSV has no data for that
              purl type: every query would come back empty, so they are skipped. Skipped is not clean: treat them
              as unknown.
            </p>
          )}
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13 }}>
            <thead>
              <tr>
                <th style={th}>Component</th>
                <th style={{ ...th, width: 120 }}>Findings</th>
                <th style={th}>Advisories</th>
              </tr>
            </thead>
            <tbody>
              {g.list.map((r) => (
                <Row key={r.c.purl} r={r} warn={warnByPurl.get(r.c.purl)} />
              ))}
            </tbody>
          </table>
        </>
      )}
    </section>
  )
}

// One component row. The reveal/UI state is LOCAL to the row: no keyed maps
// in the parent, and toggling one row never re-renders the others.
function Row({ r, warn }: { r: GroupRow; warn: string | undefined }) {
  const [expanded, setExpanded] = useState(false)
  const [showAll, setShowAll] = useState(false)
  const [deleted, setDeleted] = useState('')
  const [updating, setUpdating] = useState('')

  const adv = r.fs.length > 0 ? advice(r) : null
  const sources = r.c.sources ?? []
  const expandable = sources.length > 0 || !!adv
  const actable = deleted !== '' && deleted !== 'copied'

  return (
    <tr key={r.c.purl}>
      <td style={{ ...td, fontFamily: 'monospace' }}>
        {/* Header: arrow + name toggles the detail (paths + actions). The
            actions live INSIDE the expansion so you always see the path a
            button would touch before pressing it. */}
        <div
          onClick={expandable ? () => setExpanded((v) => !v) : undefined}
          title={expandable ? 'Click to see where it is installed and what you can do about it' : undefined}
          style={{ cursor: expandable ? 'pointer' : 'default', display: 'flex', gap: 8, alignItems: 'baseline' }}
        >
          <span style={{ color: 'var(--soft)', width: 10 }}>{expandable ? (expanded ? '▾' : '▸') : ''}</span>
          <span style={{ textDecoration: expandable ? 'underline dotted' : 'none', textUnderlineOffset: 3 }}>
            {r.c.name}@{r.c.version}
          </span>
        </div>
        {adv && (
          <div style={{ color: 'var(--ok)', fontSize: 12, marginTop: 4, fontFamily: 'system-ui, sans-serif', whiteSpace: 'normal' }}>
            → {adv}
          </div>
        )}
        {warn && <div style={{ color: 'var(--warn-amber)', fontSize: 12, marginTop: 4 }}>⚠ {warn}</div>}
        {r.c.installed === false && (
          <div style={{ color: 'var(--soft)', fontSize: 12, marginTop: 4 }}>
            leftover folder: not loaded by the editor anymore
          </div>
        )}
        {expanded && (
          <div style={{ marginTop: 6, display: 'grid', gap: 2, justifyContent: 'start', justifyItems: 'start' }}>
            {sources.map((s) => (
              <span
                key={s}
                title={s.startsWith('+') ? undefined : 'Copy'}
                onClick={() => {
                  if (s.startsWith('+')) return
                  void copyText(s)
                  setDeleted('copied')
                }}
                style={{ color: 'var(--soft)', fontSize: 12, cursor: s.startsWith('+') ? 'default' : 'pointer' }}
              >
                {s}
                {deleted === 'copied' ? ' copied' : ''}
              </span>
            ))}
            {adv && (
              <div style={{ display: 'flex', gap: 10, marginTop: 8 }}>
                {updatable(r.c) && (
                  <button
                    style={{ ...btn, color: 'var(--ok)', fontSize: 11, padding: '2px 8px', opacity: actable ? 0.5 : 1 }}
                    disabled={updating === 'running' || actable}
                    title="Run the update command shown here, then rescan to verify"
                    onClick={async () => {
                      setUpdating('running')
                      try {
                        const out = await updateComponent(r.c.ecosystem, r.c.name, r.c.repo ?? '')
                        setUpdating('done — rescan to verify\n' + out.slice(-300))
                      } catch (err) {
                        setUpdating(`failed: ${err}`)
                      }
                    }}
                  >
                    Update
                  </button>
                )}
                {!updatable(r.c) && manualURL(r.c) && bestFixed(r.fs) && (
                  <button
                    style={{ ...btn, color: 'var(--ok)', fontSize: 11, padding: '2px 8px' }}
                    title="We cannot run a reliable update command for this one: open its project page and update by hand"
                    onClick={() => openExternal(manualURL(r.c) as string)}
                  >
                    Update manually
                  </button>
                )}
                {r.c.ecosystem === 'go' && (
                  <button
                    style={{ ...btn, color: 'var(--danger)', fontSize: 11, padding: '2px 8px' }}
                    title="Delete the tool binary from GOBIN — it removes every module embedded in it"
                    onClick={async () => {
                      try {
                        await uninstallBinary(sources[0])
                        setDeleted('uninstalled — rescan to see the report without it')
                      } catch (err) {
                        setDeleted(`error: ${err}`)
                      }
                    }}
                  >
                    Uninstall
                  </button>
                )}
                {r.c.installed === false && (
                  <button
                    style={{ ...btn, color: 'var(--danger)', fontSize: 11, padding: '2px 8px' }}
                    title="Delete this leftover folder"
                    onClick={async () => {
                      try {
                        await deleteFolder(sources[0])
                        setDeleted('deleted — rescan to see the report without it')
                      } catch (err) {
                        setDeleted(`error: ${err}`)
                      }
                    }}
                  >
                    delete folder
                  </button>
                )}
              </div>
            )}
            {updating && updating !== 'running' && (
              <div style={{ color: 'var(--soft)', whiteSpace: 'pre-wrap', marginTop: 4 }}>{updating}</div>
            )}
            {updating === 'running' && <div style={{ color: 'var(--soft)', marginTop: 4 }}>running…</div>}
            {deleted.startsWith('uninstalled') && (
              <div style={{ color: 'var(--ok)', marginTop: 4 }}>{deleted}</div>
            )}
            {deleted.startsWith('deleted') && (
              <div style={{ color: 'var(--ok)', marginTop: 4 }}>{deleted}</div>
            )}
            {deleted.startsWith('error:') && (
              <div style={{ color: 'var(--danger)', whiteSpace: 'normal', marginTop: 4 }}>{deleted}</div>
            )}
          </div>
        )}
      </td>
      <td style={td}>
        {r.fs.length ? (
          <span style={{ display: 'inline-block', fontSize: 12 }}>
            {severityCounts(r.fs).map(({ sev: s, n }) => (
              <div key={s} style={{ color: COLOR[s] ?? 'var(--body-text)', whiteSpace: 'nowrap' }}>
                <span style={{ display: 'inline-block', width: 20, textAlign: 'right', fontVariantNumeric: 'tabular-nums' }}>{n}</span> {s}
              </div>
            ))}
          </span>
        ) : isCovered(r.c) ? (
          <span style={{ color: 'var(--ok)' }}>None</span>
        ) : (
          <span style={{ color: 'var(--dim)' }} title="No public advisory source covers this ecosystem">n/a</span>
        )}
      </td>
      <td style={{ ...td, color: 'var(--soft)' }}>
        {[...r.fs]
          .sort((a, b) => (RANK[b.severity] ?? 0) - (RANK[a.severity] ?? 0))
          .slice(0, showAll ? undefined : MAX_ADVISORIES)
          .map((f) => (
            <div key={f.id}>
              <a
                href={advisoryURL(f)}
                title={`${advisoryURL(f)}\n\n${f.summary ?? ''}`}
                onClick={(e) => {
                  e.preventDefault()
                  openExternal(advisoryURL(f))
                }}
                style={{ color: COLOR[f.severity] ?? 'var(--body-text)', textDecoration: 'none', borderBottom: '1px dotted currentColor' }}
              >
                {f.id}
              </a>
              {f.known_exploited && (
                <span
                  title="In CISA's Known Exploited Vulnerabilities catalog: exploited in the wild"
                  style={{ color: 'var(--danger)', fontWeight: 700, fontSize: 11, marginLeft: 6 }}
                >
                  KEV
                </span>
              )}
              {f.public_exploit && (
                <span
                  title="A working public exploit exists (Exploit-DB)"
                  style={{ color: 'var(--warn-amber)', fontWeight: 700, fontSize: 11, marginLeft: 6 }}
                >
                  exploit
                </span>
              )}
              {f.epss !== undefined && (
                <span
                  title="EPSS (FIRST.org): probability of exploitation in the next 30 days"
                  style={{
                    color: f.epss >= 0.1 ? 'var(--danger)' : f.epss >= 0.01 ? 'var(--sev-high)' : 'var(--soft)',
                    fontSize: 11,
                    marginLeft: 6,
                  }}
                >
                  EPSS {(f.epss * 100).toFixed(1)}%
                </span>
              )}
              {f.summary ? ` - ${shorten(f.summary)}` : ''}
              {f.fixed_version ? <span style={{ color: 'var(--ok)' }}> (fixed in {f.fixed_version})</span> : null}
            </div>
          ))}
        {r.fs.length > MAX_ADVISORIES && (
          <div
            style={{ color: 'var(--dim)', cursor: 'pointer' }}
            onClick={() => setShowAll((v) => !v)}
          >
            {showAll ? 'show less' : `+${r.fs.length - MAX_ADVISORIES} more`}
          </div>
        )}
      </td>
    </tr>
  )
}

import type { ProgressUpdate } from '../api'
import { panel, sectionTitle } from '../ui'

// The live checklist while a scan runs: ecosystems collected and audit
// sources finished, with a progress bar.
export function ScanProgress({ progress }: { progress: ProgressUpdate[] }) {
  const ex = progress.filter((p) => p.stage === 'extract')
  const au = progress.filter((p) => p.stage === 'audit')
  const exDone = ex.filter((p) => p.done).length
  const auDone = au.filter((p) => p.done).length
  const doneItems = exDone + auDone
  const totalItems = ex.length + au.length
  const pct = totalItems > 0 ? Math.round((doneItems / totalItems) * 100) : 0
  const pending = progress.filter((p) => !p.done).map((p) => p.item)
  return (
    <section style={{ ...panel, padding: 12, marginBottom: 12 }}>
      <h2 style={sectionTitle}>Working</h2>
      <div style={{ fontSize: 13, marginBottom: 8 }}>
        {ex.length > 0 && <span><b>{exDone}</b>/{ex.length} ecosystems</span>}
        {au.length > 0 && <span style={{ marginLeft: 16 }}><b>{auDone}</b>/{au.length} audit sources</span>}
        {pending.length > 0 && <span style={{ color: 'var(--soft)', marginLeft: 16 }}>working on: {pending.join(', ')}</span>}
      </div>
      <div style={{ height: 6, background: 'var(--row-soft)', borderRadius: 3 }}>
        <div style={{ width: `${pct}%`, height: '100%', background: 'var(--primary)', borderRadius: 3, transition: 'width 0.3s ease' }} />
      </div>
    </section>
  )
}

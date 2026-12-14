import type { Group } from '../types'
import { indexMore, panel, sectionTitle } from '../ui'

// The sticky section index on the right. It scrolls the page 3x faster while
// hovered (wired in App, which owns the ref).
export function Sidebar(props: {
  groups: Group[]
  indexWindow: { start: number; items: Group[] }
  activeEco: string
  indexRef: React.RefObject<HTMLElement | null>
  onNavigate: (eco: string) => void
}) {
  const { groups, indexWindow, activeEco } = props
  return (
    <aside
      ref={props.indexRef as React.Ref<HTMLElement>}
      style={{ position: 'sticky', top: 84, width: 132, flexShrink: 0, alignSelf: 'flex-start', ...panel, padding: 8, maxHeight: 'calc(100vh - 120px)' }}
    >
      <div style={sectionTitle}>Sections</div>
      {indexWindow.start > 0 && (
        <div style={indexMore} onClick={() => props.onNavigate(groups[indexWindow.start - 1].eco)}>▲</div>
      )}
      {indexWindow.items.map((g) => (
        <div
          key={g.eco}
          onClick={() => props.onNavigate(g.eco)}
          style={{
            padding: '3px 8px',
            fontSize: 13,
            borderRadius: 4,
            cursor: 'pointer',
            background: g.eco === activeEco ? 'var(--row-soft)' : 'transparent',
            color: g.eco === activeEco ? 'var(--bright)' : 'var(--soft)',
            fontWeight: g.eco === activeEco ? 600 : 400,
          }}
        >
          {g.eco}
          {g.vuln > 0 && <span style={{ color: 'var(--danger)', marginLeft: 6 }}>·{g.vuln}</span>}
        </div>
      ))}
      {indexWindow.start + indexWindow.items.length < groups.length && (
        <div style={indexMore} onClick={() => props.onNavigate(groups[indexWindow.start + indexWindow.items.length].eco)}>▼</div>
      )}
    </aside>
  )
}

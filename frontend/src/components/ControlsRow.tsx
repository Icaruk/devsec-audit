import { btn, input } from '../ui'

export type Filter = 'all' | 'vuln' | 'orphan'

// The controls row: what to show on the left, expand/collapse on the right,
// and the name filter on its own line below.
export function ControlsRow(props: {
  filter: Filter
  onFilter: (f: Filter) => void
  query: string
  onQuery: (q: string) => void
  allOpen: boolean
  allClosed: boolean
  onExpandAll: () => void
  onCollapseAll: () => void
}) {
  return (
    <section style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', marginBottom: 12 }}>
      <select
        value={props.filter}
        onChange={(e) => props.onFilter(e.target.value as Filter)}
        style={{ ...input, width: 180 }}
        title="Which components to show"
      >
        <option value="all">All</option>
        <option value="vuln">Vulnerable</option>
        <option value="orphan">Orphan (not loaded)</option>
      </select>
      <button
        style={{ ...btn, background: props.allOpen ? 'var(--row-active)' : 'transparent', marginLeft: 'auto' }}
        onClick={props.onExpandAll}
        title="Expand every section"
      >
        Expand all
      </button>
      <button
        style={{ ...btn, background: props.allClosed ? 'var(--row-active)' : 'transparent' }}
        onClick={props.onCollapseAll}
        title="Collapse every section"
      >
        Collapse all
      </button>
      <input
        placeholder="Filter by name or version"
        value={props.query}
        onChange={(e) => props.onQuery(e.target.value)}
        style={{ ...input, width: '100%' }}
      />
    </section>
  )
}

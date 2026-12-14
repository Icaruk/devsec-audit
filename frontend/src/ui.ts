// Shared style objects for the dashboard. Every color references the token
// block in public/style.css (:root) — no literals live here.
import type { CSSProperties } from 'react'

export const muted: CSSProperties = { color: 'var(--soft)' }
export const th: CSSProperties = { textAlign: 'left', padding: '8px 12px', color: 'var(--soft)', fontWeight: 600 }
export const td: CSSProperties = { padding: '12px', borderTop: '1px solid var(--panel-border)', verticalAlign: 'top' }
export const panel: CSSProperties = {
  background: 'var(--panel-bg)',
  border: '1px solid var(--panel-border)',
  borderRadius: 8,
}
export const input: CSSProperties = {
  padding: '6px 10px',
  background: 'var(--input-bg)',
  border: '1px solid var(--input-border)',
  color: 'var(--body-text)',
  borderRadius: 6,
}
export const btn: CSSProperties = {
  ...input,
  cursor: 'pointer',
  color: 'var(--body-text)',
}
export const primary: CSSProperties = {
  padding: '8px 20px',
  background: 'var(--primary)',
  color: '#fff',
  border: 'none',
  borderRadius: 6,
  fontWeight: 600,
  cursor: 'pointer',
}
export const sectionTitle: CSSProperties = {
  fontSize: 12,
  letterSpacing: '0.08em',
  textTransform: 'uppercase',
  color: 'var(--soft)',
  margin: '0 0 8px',
}
export const indexMore: CSSProperties = {
  padding: '2px 6px',
  textAlign: 'center',
  color: 'var(--dim)',
  cursor: 'pointer',
  fontSize: 11,
}
export const chip: CSSProperties = {
  fontSize: 12,
  border: '1px solid var(--input-border)',
  borderRadius: 10,
  padding: '1px 8px',
  color: 'var(--arrow)',
}

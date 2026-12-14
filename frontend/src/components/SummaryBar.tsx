import { useState } from 'react'
import { Dialogs } from '@wailsio/runtime'
import { MOCK, saveReport } from '../api'
import { COLOR } from '../types'
import type { Report } from '../types'
import { btn, input, panel } from '../ui'

// The summary strip: risk headline, config provenance and the report
// generator. Owns the report-format state and the save flow.
export function SummaryBar({ report }: { report: Report | null }) {
  const [reportFmt, setReportFmt] = useState<'text' | 'json'>('text')
  const [reportMsg, setReportMsg] = useState('')
  const total = report?.sbom?.components?.length ?? 0
  const vulnerable = new Set((report?.findings ?? []).map((f) => f.component)).size

  const generate = async () => {
    if (MOCK) {
      setReportMsg('Saving is disabled in mock mode')
      return
    }
    const isJSON = reportFmt === 'json'
    const path = await Dialogs.SaveFile({
      Title: 'Save report',
      Filename: `devsec-audit-report.${isJSON ? 'json' : 'txt'}`,
      CanCreateDirectories: true,
      Filters: isJSON ? [{ DisplayName: 'JSON', Pattern: '*.json' }] : [{ DisplayName: 'Text', Pattern: '*.txt' }],
    })
    if (!path) return
    try {
      await saveReport(reportFmt, path)
      setReportMsg(`Saved ${path}`)
    } catch (err) {
      setReportMsg(`Could not save: ${err}`)
    }
  }

  return (
    <section style={{ ...panel, padding: '12px 16px', display: 'flex', gap: 16, alignItems: 'flex-start', marginBottom: 12 }}>
      {/* Two columns: the risk summary on the left, the report
          controls stacked on the right. */}
      <div style={{ minWidth: 0 }}>
        <div>
          <b style={{ color: vulnerable ? 'var(--danger)' : 'var(--ok)' }}>{vulnerable}</b> vulnerable of {total} total
          components
        </div>
        {severityTotals(report).length > 0 && (
          <div style={{ color: 'var(--soft)', fontSize: 12, marginTop: 4 }}>
            (
            {severityTotals(report).map(({ sev, n }, i) => (
              <span key={sev}>
                {i > 0 && ' · '}
                <span style={{ color: COLOR[sev], fontWeight: 600 }}>{n}</span> {sev}
              </span>
            ))}
            )
          </div>
        )}
      </div>
      <div style={{ marginLeft: 'auto', display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: 8 }}>
        <button style={btn} onClick={generate}>
          Generate report
        </button>
        <select value={reportFmt} onChange={(e) => setReportFmt(e.target.value as 'text' | 'json')} style={input}>
          <option value="text">Plain text</option>
          <option value="json">JSON</option>
        </select>
        {reportMsg && <span style={{ color: 'var(--soft)', fontSize: 12, width: 260, textAlign: 'right' }}>{reportMsg}</span>}
      </div>
    </section>
  )
}

// severityTotals: findings of each severity across the whole report, worst
// first. The counts add up to the findings total, not worth its own slot.
function severityTotals(report: Report | null): { sev: string; n: number }[] {
  const fs = report?.findings ?? []
  const out: { sev: string; n: number }[] = []
  for (const sev of ['critical', 'high', 'medium', 'low']) {
    const n = fs.filter((f) => f.severity === sev).length
    if (n > 0) out.push({ sev, n })
  }
  return out
}

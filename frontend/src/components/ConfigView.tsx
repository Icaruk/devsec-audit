import { useEffect, useState } from 'react'
import CodeMirror from '@uiw/react-codemirror'
import { yaml as yamlLang } from '@codemirror/lang-yaml'
import { oneDark } from '@codemirror/theme-one-dark'
import { Dialogs } from '@wailsio/runtime'
import { MOCK, copyText, createConfig, openConfigFolder, readConfigFile, resolveConfig, writeConfigFile } from '../api'
import { btn, input, muted, panel, sectionTitle } from '../ui'

// The Config view: where the config file lives, an editor for it, and the
// discovery rules. The chosen path is lifted to App: the Scan button runs
// against it.
export function ConfigView(props: { cfgPath: string; onCfgPath: (p: string) => void; onBack: () => void }) {
  // `resolved` is what a scan with the current input would use; cfgErr is
  // set when it cannot be read.
  const [resolved, setResolved] = useState('built-in defaults')
  const [cfgErr, setCfgErr] = useState('')
  const [cfgMsg, setCfgMsg] = useState('')
  const cfgPath = props.cfgPath
  const setCfgPath = props.onCfgPath
  // Config editor: the YAML text loaded from disk, and where it was loaded
  // from ("" = nothing loaded yet).
  const [draft, setDraft] = useState<string | null>(null)
  const [loadedFrom, setLoadedFrom] = useState('')
  const [editErr, setEditErr] = useState('')
  const [saveMsg, setSaveMsg] = useState('')

  useEffect(() => {
    let stale = false
    resolveConfig(cfgPath.trim())
      .then((r) => {
        if (stale) return
        setCfgErr('')
        setResolved(r)
      })
      .catch((err: any) => {
        if (!stale) setCfgErr(String(err))
      })
    return () => {
      stale = true
    }
  }, [cfgPath])

  const browseConfig = async () => {
    const picked = await Dialogs.OpenFile({ CanChooseFiles: true, Title: 'Config file', Filters: [{ DisplayName: 'YAML', Pattern: '*.yaml;*.yml' }] })
    if (typeof picked === 'string' && picked) setCfgPath(picked)
  }

  // createCfg writes the starter config where discovery already looks and
  // points the field at it. An existing file is never overwritten.
  const createCfg = async () => {
    try {
      const r = await createConfig()
      setCfgPath(r.path)
      setCfgMsg(r.created ? `Created ${r.path}` : `Already exists, left untouched: ${r.path}`)
    } catch (err) {
      setCfgMsg(`Could not create it: ${err}`)
    }
  }

  return (
    <>
      <button style={{ ...btn, marginBottom: 16 }} onClick={props.onBack}>
        ← Back
      </button>

      <section style={{ ...panel, padding: 16, marginBottom: 16 }}>
        <h2 style={sectionTitle}>Config file</h2>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          <input
            value={cfgPath}
            onChange={(e) => setCfgPath(e.target.value)}
            placeholder="leave empty to use discovery"
            style={{ ...input, flex: 1, minWidth: 320 }}
          />
          {!MOCK && <button style={btn} onClick={browseConfig}>Browse</button>}
        </div>
        <div style={{ marginTop: 10, display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          <button style={btn} onClick={createCfg} disabled={MOCK}>
            Create config file
          </button>
          {cfgMsg && <span style={{ ...muted, fontSize: 13 }}>{cfgMsg}</span>}
        </div>
        <p style={{ margin: '10px 0 0', fontSize: 13, color: cfgErr ? 'var(--danger)' : 'var(--soft)' }}>
          {cfgErr ? `Cannot read config: ${cfgErr}` : `Uses: ${resolved}`}
        </p>
        <div style={{ marginTop: 10, display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <button
            style={btn}
            onClick={async () => {
              await copyText(resolved === 'built-in defaults' ? '' : resolved)
              setCfgMsg('Path copied to clipboard')
            }}
          >
            Copy path
          </button>
          <button
            style={btn}
            onClick={async () => {
              try {
                await openConfigFolder(resolved === 'built-in defaults' ? '' : resolved)
                setCfgMsg('')
              } catch (err) {
                setCfgMsg(`Could not open the folder: ${err}`)
              }
            }}
          >
            Open folder
          </button>
        </div>
      </section>

      <section style={{ ...panel, padding: 16, marginBottom: 16 }}>
        <h2 style={sectionTitle}>Edit</h2>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', marginBottom: 10 }}>
          <button
            style={btn}
            onClick={async () => {
              setEditErr('')
              setSaveMsg('')
              const path = cfgPath || (resolved !== 'built-in defaults' ? resolved : '')
              if (!path) {
                setEditErr('No config file to edit: create one first.')
                return
              }
              try {
                setDraft(await readConfigFile(path))
                setLoadedFrom(path)
              } catch (err) {
                setEditErr(`Cannot read ${path}: ${err}`)
              }
            }}
          >
            Load
          </button>
          <button
            style={{ ...btn, fontWeight: 600 }}
            disabled={draft === null}
            onClick={async () => {
              setEditErr('')
              setSaveMsg('')
              const path = cfgPath || loadedFrom
              try {
                await writeConfigFile(path, draft ?? '')
                setSaveMsg(`Saved to ${path}`)
              } catch (err) {
                setEditErr(String(err))
              }
            }}
          >
            Save
          </button>
          {loadedFrom && <span style={{ ...muted, fontSize: 13 }}>{loadedFrom}</span>}
        </div>
        {draft !== null && (
          <div style={{ border: '1px solid var(--row-soft)', borderRadius: 8, overflow: 'hidden' }}>
            <CodeMirror
              value={draft}
              height='420px'
              extensions={[yamlLang()]}
              theme={oneDark}
              onChange={setDraft}
              basicSetup={{ foldGutter: false }}
            />
          </div>
        )}
        <p style={{ margin: '10px 0 0', fontSize: 13, whiteSpace: 'pre-wrap', color: editErr ? 'var(--danger)' : 'var(--soft)' }}>
          {editErr || saveMsg || 'Save validates syntax, schema and config rules; it refuses to write when there are problems.'}
        </p>
      </section>

      <section style={{ ...panel, padding: 16 }}>
        <h2 style={sectionTitle}>How it is found</h2>
        <ol style={{ margin: 0, paddingLeft: 20, color: 'var(--soft)', fontSize: 13, lineHeight: 1.9 }}>
          <li>The path above, when set</li>
          <li>
            <code>$DEVSEC_AUDIT_CONFIG</code>
          </li>
          <li>
            <code>./devsec-audit.yaml</code> in the current directory
          </li>
          <li>
            the user config dir: <code>%APPDATA%</code>, <code>~/Library/Application Support</code> or{' '}
            <code>~/.config</code>, under <code>devsec-audit/config.yaml</code>
          </li>
          <li>built-in defaults: every ecosystem, audited against OSV</li>
        </ol>
        <p style={{ margin: '12px 0 0', color: 'var(--soft)', fontSize: 13 }}>
          A missing file falls through to the next one; a path you set here that cannot be read is an error.
        </p>
      </section>
    </>
  )
}

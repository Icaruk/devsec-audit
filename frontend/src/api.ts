// Bridge between the UI and the Go service. In mock mode (`vite --mode mock`,
// or VITE_MOCK=true) it serves a real report exported from the test
// container, so the UI can be developed in a plain browser with no Wails
// runtime and no real scan. Regenerate it with `task mock`.
import { Events as RuntimeEvents, Browser } from '@wailsio/runtime'
import { ScanService } from '../bindings/github.com/devsec-audit/devsec-audit'

// openExternal: the Wails webview has no browser to navigate, so links go to
// the system browser; in mock mode (a plain tab) a normal window works.
export function openExternal(url: string) {
  if (MOCK) window.open(url, '_blank', 'noopener')
  else void Browser.OpenURL(url)
}

export const MOCK = (import.meta.env as unknown as Record<string, unknown>).VITE_MOCK === 'true'

export async function resolveConfig(path: string): Promise<string> {
  if (MOCK) return path || 'built-in defaults'
  const p = await ScanService.ResolveConfig(path)
  return p || 'built-in defaults'
}

export async function runScan(path: string): Promise<unknown> {
  if (MOCK) {
    for (const item of ['npm', 'pnpm', 'bun', 'uv', 'pip', 'cargo', 'go', 'gem', 'composer', 'dpkg', 'vscode', 'winget', 'mise', 'mcp']) {
      progressCb?.({ stage: 'extract', item, done: false })
      await new Promise((r) => setTimeout(r, 120))
      progressCb?.({ stage: 'extract', item, done: true })
    }
    for (const source of ['osv', 'github', 'nvd']) {
      progressCb?.({ stage: 'audit', item: source, done: false })
      await new Promise((r) => setTimeout(r, 300))
      progressCb?.({ stage: 'audit', item: source, done: true })
    }
    const res = await fetch('/mock/report.json')
    if (!res.ok) throw new Error(`mock report: HTTP ${res.status}`)
    return res.json()
  }
  return ScanService.Scan(path)
}

// createConfig writes the starter config where discovery looks. The backend
// never overwrites an existing file.
export async function createConfig(): Promise<{ path: string; created: boolean }> {
  if (MOCK) return { path: '~/.config/devsec-audit/config.yaml', created: true }
  const r: any = await ScanService.CreateConfig()
  return r
}

// saveReport writes the last scan to path as "text" or "json".
export async function saveReport(format: string, path: string): Promise<void> {
  await ScanService.SaveReport(format, path)
}

// copyText puts text on the clipboard (Wails clipboard in the app).
export async function copyText(text: string): Promise<void> {
  const { Clipboard } = await import('@wailsio/runtime')
  await Clipboard.SetText(text)
}

// openConfigFolder opens in Explorer the folder of the resolved config (or
// the user config dir when defaults are in use).
export async function openConfigFolder(resolved: string): Promise<void> {
  await ScanService.OpenConfigFolder(resolved)
}

// deleteFolder removes a leftover extension folder the report marked as
// not loaded. The backend refuses anything that is not an extension folder.
export async function deleteFolder(path: string): Promise<void> {
  if (MOCK) return
  await ScanService.DeleteFolder(path)
}

// uninstallBinary deletes a Go tool binary from GOBIN. The backend only
// accepts paths inside that directory.
export async function uninstallBinary(path: string): Promise<void> {
  if (MOCK) return
  await ScanService.UninstallBinary(path)
}

// updateComponent runs the upgrade command for one component (built from an
// allowlist in the backend) and returns the command output.
export async function updateComponent(ecosystem: string, name: string, repo: string): Promise<string> {
  if (MOCK) return 'mock: updated'
  return ScanService.UpdateComponent(ecosystem, name, repo)
}

export async function version(): Promise<string> {
  if (MOCK) return '0.1.0'
  return ScanService.Version()
}

// readConfigFile returns the raw YAML of a config file for the editor.
export async function readConfigFile(path: string): Promise<string> {
  return ScanService.ReadConfigFile(path)
}

// writeConfigFile validates (syntax + schema + rules) and writes atomically;
// it rejects the write when there are problems.
export async function writeConfigFile(path: string, content: string): Promise<void> {
  await ScanService.WriteConfigFile(path, content)
}

// ProgressUpdate is one pipeline transition: an ecosystem being collected or
// an audit source finishing. The UI renders these as a live checklist.
export interface ProgressUpdate {
  stage: string
  item: string
  done: boolean
}

let progressCb: ((p: ProgressUpdate) => void) | null = null

// onProgress registers the single progress listener. In the app it subscribes
// to the Wails event; in mock mode the fake scan drives it directly.
export function onProgress(cb: (p: ProgressUpdate) => void): void {
  progressCb = cb
  if (!MOCK) {
    RuntimeEvents.On('scan:progress', (e: any) => {
      progressCb?.({ stage: e.data.phase, item: e.data.item ?? '', done: !!e.data.done })
    })
  }
}

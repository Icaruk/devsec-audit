# devsec-audit

Audit your **developer machine**, not your repos, for known vulnerabilities
in everything installed: OS packages, language toolchains, IDE and browser
extensions.

![The devsec-audit desktop app after a scan](docs/screenshot-gui.png)

## How it works

One YAML config drives a serial pipeline; `extract` and `normalize` always
run, the rest are optional stages:

1. **Extract**: collectors per package manager, in parallel.
2. **Normalize**: one inventory keyed by
   [purl](https://github.com/package-url/purl-spec); `lodash` from npm, pnpm
   and bun is one component, not three.
3. **Audit**: sources run in parallel, enriched with KEV, EPSS and
   Exploit-DB.
4. **Export**: table, JSON or SARIF; file, HTTP or database sinks.

## Coverage

Audited against **OSV** (GHSA, RustSec, the Go vulnerability database, PyPA,
RubySec, distro trackers): npm, pnpm, bun, pip, uv, cargo, go, gem, composer,
dotnet, dpkg, swift (SwiftURL) and VS Code / Cursor / Windsurf extensions
(Marketplace ids, plus GIT-range advisories by repository tag). Runtimes past
their **end-of-life** date are flagged per endoflife.date. Desktop apps in the
catalog (Chrome, Firefox, Brave, OBS) are checked against their upstream
feeds: installed behind current = `APP-OUTDATED`. Installed releases of
supply-chain campaigns (Shai-Hulud and successors) are flagged from the
community compromised-packages feed (`go run ./cmd/iocsync` regenerates it).
GitHub Advisory and NVD are stubs.

Collected and listed with no advisory source yet (the UI says *No data
source*, never a green *OK*): winget and scoop on Windows, mise toolchains.
`devsec-audit ecosystems` lists everything it can collect.

## CLI

```
$ devsec-audit scan
components: 365
findings:   442
MEDIUM   GHSA-29mw-wpgm-hmr9    pkg:npm/lodash@4.17.20
CRITICAL GHSA-xvch-5gv4-984h    pkg:npm/minimist@0.2.1
...
```

```bash
devsec-audit scan                       # all ecosystems, OSV audit
devsec-audit scan -o json               # machine-readable report
devsec-audit scan --sarif report.sarif  # SARIF 2.2 for code scanning
devsec-audit ecosystems                 # what it can collect
```

No arguments opens the **desktop app** (same binary): the report grouped by
ecosystem, with a config editor. `config.example.yaml` is the template;
`config.schema.json` gives YAML autocomplete in editors. Audit answers are
cached in a local bbolt DB (default TTL 24 h, configurable); same findings,
~7 s cold → ~0.7 s warm.

## Build

Requires Go 1.27+, Node 20+, [Task](https://taskfile.dev) and the Wails v3
CLI (`go install github.com/wailsapp/wails/v3/cmd/wails3@latest`).

```bash
cd frontend && npm install && cd ..
task gui        # bin/devsec-audit.exe  (CLI + desktop app, one binary)
task cli        # CLI only, no Wails/webkit (containers, CI)
task scan       # build the CLI and scan, args after --
task check      # vet + tests, both build modes
task bindings   # regenerate frontend TS bindings after a service change
```

Per-OS GUI deps: Windows ships WebView2; Linux needs `libgtk-3-dev
libwebkit2gtk-4.1-dev pkg-config`; macOS needs the Xcode command line
tools. The CLI mode needs none of those and cross-compiles from anywhere:

```bash
GOOS=linux CGO_ENABLED=0 go build -tags cli -o devsec-audit-linux .
GOOS=darwin CGO_ENABLED=0 go build -tags cli -o devsec-audit-darwin .
```

The desktop app cannot be cross-compiled: Wails links the webkit of the
target OS (on Linux even the headless build pulls pkg-config/webkit).

## Testing

```bash
go test ./internal/...   # parser tests against captured real output
task test:container      # integration: scan a disposable container, assert
task test:host           # Windows only: real winget, scoop and the apps
                         # registry (read-only)
```

The integration test builds `Containerfile`, a disposable dev machine with
known-vulnerable packages in ten ecosystems, scans it and asserts the result.

## Layout

Every source is its own package under `internal/extract/<eco>` or
`internal/audit/<source>`: I/O in one file, a pure parser in another, tested
against real command output. The cores hold only types and registries; wire-up
lives in `internal/task/wire.go`. `AGENTS.md` documents the pipeline contract
in depth.

## Status

Early but real. Next: GitHub Advisory and NVD sources. Licensed MIT.

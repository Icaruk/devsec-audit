# devsec-audit - agent notes

Audits the dev MACHINE (not repos) for CVEs in everything installed. One
binary, two modes: with args = CLI (Cobra), without args = GUI (Wails v3 + React).

## Pipeline (core concept)

The config (see Config discovery) drives a pipeline. extract and normalize are
mandatory and implicit (not in the YAML). The rest are optional stages that
run in order (serial):

    extract -> normalize -> [optional pipeline stages]

- extract: collectors per ecosystem, run in parallel (errgroup).
- normalize: raw -> canonical SBOM (purl) + dedup by purl. It is the contract
  boundary: everything downstream consumes the normalized SBOM.
- audit: sources run in parallel within one step.
- parallel: sub-steps run in parallel (errgroup).
- export_*: sinks the report (file/http/mongodb/mysql).

Rule: steps run in serial; the only concurrency BETWEEN steps is a parallel.
The sub-steps of parallel must only READ rep, never mutate it (exports
serialize and ship; audit parallelizes its own sources internally, so nothing
nests audit inside parallel).

## Parallelism

Where the work runs concurrently, and where it used to not:

- extract: collectors across ecosystems (errgroup). The go collector is the
  exception in shape: one `go version -m` per binary, 4 at a time.
- audit: sources in parallel; inside OSV, 24 queries in flight over ONE
  keep-alive HTTP/2 client. Go's default client keeps 2 idle conns per host,
  so with 8+ in flight most requests paid a fresh TLS handshake; that was the
  biggest single cost.
- OSV cannot answer for most "generic" purls (winget, scoop, mise,
  browsers): those are skipped instead of queried. VS Code extensions are
  the exception: queried by Marketplace id (publisher.name) under OSV's
  "VSCode" ecosystem (OpenSSF MAL-* entries; verified live with
  MAL-2026-5161). NOT covered: GIT-range records filed against the source
  repo, which need tag-commit queries (pattern in
  Icaruk/safe-extension-updater). On a Windows dev machine the skipped
  set is ~350 of 800 components. (GIT-range advisories ARE implemented
  for VS Code extensions; see the three-identities bullet below.)
- VS Code extensions match under THREE identities: Marketplace id
  (name+version, VSCode ecosystem), and the manifest `repository`'s tag
  commits for GIT-range advisories (tags read over git-over-HTTP, no API
  quota; `vscode-` prefixed tags win in monorepos; each GIT finding is
  validated against the repo the advisory is filed for, fail open when the
  entry cannot be fetched). Ported from Icaruk/safe-extension-updater.
- OSV's matcher answers MAL-* entries for ANY version (their ECOSYSTEM
  range is open: introduced 0, never ends). Parse drops vulns whose
  affected blocks pin exact versions and carry no bounding event when the
  queried version is not in the list.
- KEV (internal/audit/kev): the audit stage enriches findings with CISA's
  Known Exploited Vulnerabilities catalog, by id or alias. Best-effort:
  the catalog is cached 24h under <usercache>/devsec-audit/kev.json and
  failures never fail a scan; it adds no findings, only a flag.
- EPSS (internal/audit/epss): the audit stage also attaches FIRST.org's
  exploitation probability (0..1, next 30 days) to findings, by id or
  alias, in batches of 100 CVEs against api.first.org (no key). Daily
  cache under <usercache>/devsec-audit/epss.json (entries expire by feed
  date), best-effort like KEV; the API returns numbers as decimal
  strings, hence the rawEntry decode step.
- EOL (internal/audit/eol): flags mise runtimes and the Go toolchain whose
  release cycle reached end of life, per endoflife.date (per-product JSON,
  cached 7 days under <usercache>/devsec-audit/eol.json). Only runtime
  identities are judged (a random npm package called "node" would be a
  false positive); the longest cycle prefix matches the version; ID is
  EOL-<product>.
- Exploit-DB (internal/audit/exploitdb): the audit stage also flags
  findings whose CVE has a public exploit (files_exploits.csv `codes`
  column). The catalog moved to GitLab, ~10 MB, cached 7 days; best-effort
  like KEV.
- Gecko-family browser extensions (ecosystem "browsers", collected by
  internal/extract/firefox from every vendor's Profiles/*/extensions.json)
  are audited against Mozilla's add-on blocklist (internal/audit/mozilla):
  Remote Settings collection `addons-bloomfilters` (bucket `blocklists`),
  made of a base cascade Bloom filter — the MLBF attachment, ported to Go
  in cascade.go from mozilla/rust-cascade and verified against its test
  vectors — plus JSON stashes of recent changes. Keys are plain
  "<addon-id>:<version>" strings; the newest stash wins, then the base
  filter, exactly like Firefox's Blocklist.sys.mjs. Cached 24h under
  <usercache>/devsec-audit/firefox-blocklist.json, best-effort like KEV.
- Repo identities that cannot be checked produce WARNINGS, not findings:
  audit.Result{Findings, Warnings}, Report.Warnings. VS Code extensions
  warn when no repository is declared, it is outside GitHub, or GitHub
  answers 404 (private/gone/renamed). Same UX as
  Icaruk/safe-extension-updater's yellow line.
- steps: serial, except a `parallel` stage.

Do not switch OSV to /v1/querybatch to cut requests: it returns only
{id, modified} per vulnerability, so summaries and severities would need one
GET per advisory. Verified.

Measured: Windows host 801 components 10.1s (was 32s for 647); test container
365 components 8.5s (was 13.8s).

## Audit cache

bbolt DB (internal/cache) holding OSV answers, keyed "<endpoint>|<purl>". The
key includes the endpoint on purpose: a test against a fake server must never
read the real cache.

- Default: enabled, TTL 24h. Entries expire ON READ (`Put` always writes).
- Config: `cache: {enabled, ttl, path}`; `ttl` is a Go duration, `0` disables.
- Per run: DEVSEC_AUDIT_CACHE_TTL=0 bypasses it, DEVSEC_AUDIT_CACHE_DIR moves
  the file. Bad TTL fails at config load, not mid-scan.
- Empty results are cached too: "no advisories" is an answer.
- A cache that cannot open (locked by another scan, read-only dir) is skipped:
  it must never fail a scan.
- Why 24h: advisories are edited in place and OSV exposes `modified`, so a day
  is the usual trade between re-asking and missing a fresh advisory.

Measured (network-dependent, so ranges): container cold 7.3s -> warm 0.7s;
Windows host cold 10-20s -> warm ~5s. Cache is ~512 KB for ~350 answers.

## Modularity: one package per source

Every source is its own package with the same shape. The cores
(internal/extract, internal/audit) hold only the types, the interface and the
registry; they import nothing concrete.

    internal/extract/<eco>/   collector.go  Collect: runs the tool (I/O only)
                              parse.go     Parse: pure, []byte -> []Package
                              parse_test.go + testdata/ (REAL command output)
    internal/audit/<source>/  idem: HTTP in one file, Parse in another
    internal/task/            one file per stage + wire.go
    internal/export/          one file per sink

Rules:
- Parse never touches the network, the filesystem or exec. Collect never
  parses. That is what makes winget/scoop testable without running them.
- Test data is captured from the real tool, never typed from memory
  (`winget list` alone broke three assumptions: localized headers, one
  continuous header rule, names overflowing into the id column). Capture
  with `$lines = <cmd>; $lines | Set-Content file`: `| Out-String` wraps
  long lines at the console width and corrupts tables.
- Wire-up lives ONLY in internal/task/wire.go: a New() line per collector and
  per audit source, plus config.schema.json. Windows-only collectors go in
  wire_windows.go. A Go package cannot be named `go` (keyword): the dir is
  extract/go, the package is `golang`, imported as gocollector.
- Ecosystems without a collector yet are listed in internal/extract/stubs.
- A failed or missing tool yields no packages, never a scan error.

## Layout

    internal/
      extract/    core (Package, Collector, registry, Run) + one package per ecosystem
      audit/      core (Source, registry) + osv (real), github/nvd (stubs)
      normalize/  raw -> SBOM (purl), dedup
      sbom/       Component / SBOM + purl
      report/     Report + Finding + SARIF writer
      export/     http + file (real), mongodb/mysql (stubs)
      cache/      bbolt (stub)
      task/       runner, one file per stage, wire.go
      config/     finding + parsing of the YAML
      cli/        cobra
    main.go         GUI + CLI/GUI dispatch (build tag !cli)
    main_cli.go     CLI-only entry point (build tag cli)
    scanservice.go  Wails service, app injected via constructor (build tag !cli)
    Containerfile   test environment (disposable "dev machine")
    test/samples/   inert fixtures: fake vscode extensions, npm postinstall pkg

## Build modes (IMPORTANT)

Two build modes, selected by the `cli` build tag:

- `go build .` (no tag): the SINGLE binary, CLI + GUI. Imports Wails. On
  Linux this needs pkg-config + webkit2gtk dev headers even with -tags server.
- `go build -tags cli .`: pure-Go CLI, no Wails, no webkit, no frontend/dist.
  main.go and scanservice.go are excluded (!cli); main_cli.go is the entry.

Use `-tags cli` anywhere Wails is not wanted (containers, CI, cross-compile).
Keep the Wails imports confined to main.go + scanservice.go, both tagged !cli.

## Config schema (YAML autocomplete)

config.schema.json (draft-07) gives autocomplete + validation in VS Code via
the yaml-language-server directive on the first line of the YAML (points to
./config.schema.json).

IMPORTANT - maintained by hand. The schema enums (ecosystems, sources, type)
must be updated when registering a new collector/source/task, or they drift.
If the list changes often, generate the schema from Go (a schema subcommand)
instead of maintaining it manually.

## Config discovery

CLI and GUI share config.Resolve(explicit). First hit wins: explicit path,
$DEVSEC_AUDIT_CONFIG, ./devsec-audit.yaml (cwd), <UserConfigDir>/devsec-audit/
config.yaml, then built-in defaults. An explicit path or env var that cannot
be read is an error; a missing discovered file falls through. The path used
rides in Report.Config ("" = defaults) as provenance, so JSON, exports and
the GUI all carry it without extra plumbing.

config.example.yaml is the template and is NOT auto-discovered on purpose.
devsec-audit.yaml is gitignored: copy the template there or to the user
config dir. Never commit a devsec-audit.yaml at the repo root, or every scan
run from the repo would silently pick it up.

The GUI's Config view can write the template for you ("Create config file" ->
config.CreateDefault): it goes to <user config dir>/devsec-audit/config.yaml,
the path discovery already reads, and it NEVER overwrites an existing file
(created=false, path returned). The template is embedded from
internal/config/template.yaml, and a test asserts it is byte-identical to
config.example.yaml so the docs cannot drift from what the button writes.
The button ALSO writes config.schema.json next to the config (the $schema
directive is relative), and always refreshes it: config.yaml is never
overwritten, the schema is ours.
Writes are atomic (temp + rename) and a 0-byte existing config is treated as
a broken creation and healed with the template.

## Test container (Kiri)

Two test layers, different goals:
- `go test ./internal/...` : unit tests of each parser against captured real
  output. Fast, no container.
- `task test:container` : integration. Builds the image, starts its own
  disposable container, scans inside it and asserts the expected result
  (test/container, build tag `container`). The test owns the container
  lifecycle with t.Cleanup: this Task build IGNORES task-level `defer`, so
  never rely on it for cleanup.

Integration expectations assert PURLS, not ecosystems: a package installed by
npm, pnpm and bun becomes ONE component (same purl) and which ecosystem keeps
it is random (map order). Pinned samples get exact versions; unpinned ones
(ruff, psr/log) only a purl prefix, or every image rebuild breaks the test.
Drift-prone sets (dpkg, gem, pip) get a floor count, not an exact one.

OS packages need the distro in the purl NAMESPACE, or OSV returns nothing:
pkg:deb/tar@... is invisible, pkg:deb/ubuntu/tar@... matches (verified).
internal/extract/osdistro reads /etc/os-release; the dpkg collector stamps
Namespace on every package and normalize puts it in the purl. Without it,
~220 dpkg components were detected but audited as zero.

Containerfile builds a disposable "dev machine" (ubuntu 24.04) with Node 22,
Go 1.27.4, Rust, Bun, uv, pnpm, Python, Ruby, PHP/Composer and sample
packages installed: normal ones, known-vulnerable ones (lodash@4.17.20,
minimist@0.2.1, tar@4.4.8, django==2.2.0, urllib3==1.24.1, rack 1.6.11,
golang.org/x/text 0.3.0) and inert suspicious fixtures.

Test HERE, not on the host: the host is not a reproducible fixture. It
currently detects 10 ecosystems / ~440 findings in ~15s. Not covered:
winget and scoop (Windows-only, see collectors_windows.go), mise; dotnet
tools are covered by their parser test on real `dotnet tool list` output
captured from a .NET 8 SDK container, not in this image.

"Malicious" = DATA, not execution. The scanner is read-only; the fixtures are
inert (a postinstall that writes a marker, fake extension manifests). Never
add real malware.

The container builds the `-tags cli` binary, so it needs no webkit/frontend.
Cross-check Linux compilation from Windows before rebuilding the image (it is
slow): GOOS=linux CGO_ENABLED=0 go build -tags cli . catches build-tag
mistakes (e.g. an unused import in a !windows file).

### Windows and macOS

- Host tests (verified, `task test:host`): runs the REAL `winget list` and
  `scoop export` through the collectors, read-only. This is what covers those
  two end to end: 278 winget packages (263 with a version) and the scoop apps
  on this machine.
- winget CANNOT be covered in a Windows container: it is an MSIX client that
  does not run on Server Core (winget-cli README), and Kiri only runs Linux
  containers. Workarounds exist (extract the msix, copy
  Windows.Globalization.dll, VCRedist) but installs are reported broken.
- Containerfile.windows (UNVERIFIED): Server Core 2022 with Go, Node, scoop,
  choco and npm samples. scoop does work in servercore with -RunAsAdmin, so
  that part is plausible; it still needs a Windows host in Windows-container
  mode to be built and proven.
- macOS: there are no macOS containers. Verify on a real macOS runner (or
  the host) by building normally and running `scan`; the platform-specific
  paths are the .vscode/.bun/GOPATH locations the collectors read.

## GUI mock

`npm run dev:mock` (frontend/) runs the UI in a plain browser with no Wails
runtime and no real scan. frontend/src/api.ts is the only bridge to Go; in
mock mode it fetches frontend/public/mock/report.json, a REAL report exported
from the test container (`task mock` regenerates it). The page shows
"(mock data)" next to the title. The native file dialog is hidden in mock
mode because it does not exist outside Wails.
## Taskfile

Common tasks (Taskfile.yml; the Wails template tasks build/dev/package/sign remain).
Tasks are declared in priority order and `.taskrc` sets `sort: none`, but note
`task --list` sorts alphabetically unless you pass `--sort none`. The `common:`
include is REQUIRED: `wails3 dev` calls `common:dev:frontend` by that name, so
do not remove it (its noisy server/docker tasks are excluded via `excludes:`).

    task run                 run the desktop app (bin/devsec-audit.exe, build first)
    task cli                 build the CLI-only binary
    task gui                 build the single CLI+GUI binary
    task scan -- -o json     build CLI + run a scan (args after --)
    task bindings            regenerate frontend TS bindings
    task check               go vet, both build modes
    task container:build     build the test image (kiri build)
    task up                  build + start the test container (kept alive)
    task container:scan -- -o table   run a scan inside the container
    task container:shell     bash inside the container
    task test:container      integration: scan the container, assert the result
    task test:host           Windows only: real winget + scoop collectors (read-only)
    task mock                regenerate the GUI mock report from the container
    task down                remove the container

Container runtime is Kiri (Docker-API compatible). Use `kiri`, not `docker`.

## Wails v3 (breaks if ignored)

- Services: plain Go structs, no ctx. The app is injected via the constructor
  and registered after application.New:
  app.RegisterService(application.NewService(NewScanService(app))).
- Typed events: application.RegisterEvent[T]("name") + app.Event.Emit(name, data).
- Bindings: wails3 generate bindings -> frontend/bindings/... Regenerate when
  a service/model signature changes.
- go build ./... fails on build/ios (package main with no main outside iOS).
  Use go build . or task build.
- On Linux, Wails pulls pkg-config/webkit even with -tags server. Use the
  `cli` build tag for headless builds instead.

## Single binary on Windows (IMPORTANT)

The binary is built as a CONSOLE app on purpose (no -H windowsgui): a
WINDOWS_GUI binary prints nothing for its CLI half. `build/windows/Taskfile.yml`
is hand-edited to drop -H windowsgui; running `wails3 generate build-assets`
re-adds it, so re-apply after regenerating build assets.

The console is hidden when the GUI starts instead: internal/console calls
FreeConsole(), only for `windows && production && !cli` builds. Dev builds
keep the console so logs are visible. Known cost: a brief console flash when
the app is launched by double-click.

Also Windows-specific: the WebView2 profile defaults to %APPDATA%\<exe-name>
(the exe is also a CLI, so a browser profile next to config data is noise).
main.go sets `WindowsOptions.WebviewUserDataPath` to
%LOCALAPPDATA%\devsec-audit\WebView2 instead.
## Versioning

The product version lives in `internal/appversion` (one constant) and is shown
as a chip in the GUI header via `ScanService.Version`. When bumping it, ALSO
bump `version:` in `build/config.yml` - that one feeds the Windows file
properties / installer metadata, and nothing keeps the two in sync.

## Dependency notes


- go-sarif is v3 (github.com/owenrumney/go-sarif/v3), not v2. Requires
  Go >= 1.26.10; go.mod sits at go 1.27.4 to match the toolchain (the
  Containerfile ARG tracks it).
- purl: github.com/package-url/packageurl-go. Ecosystems without a standard
  purl type (vscode, browsers, mcp...) -> pkg:generic/...
- Ubuntu 24.04 ships Node 18; Vite 8 needs >= 22.12. The container installs
  Node 22 from the official tarball.



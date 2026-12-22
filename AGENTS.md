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
- EOL (internal/audit/eol): flags runtimes from every version manager
  (mise, nvm, asdf, volta, fnm) and the Go toolchain whose release cycle
  reached end of life, per endoflife.date (per-product JSON,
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
- Malfile (internal/audit/malfile): flags files dropped by known supply
  chain campaigns (public IOCs only: sleepergem, hades, miasma-class paths)
  and payloads hidden with invisible Unicode: Trojan Source bidi
  (CVE-2021-42574), GlassWorm variation selectors, Unicode tag characters,
  zero-width prompt injection in AI configs and skills. Walks a bounded set
  of config/persistence roots (never whole disk), skips session transcript
  trees and minified bundles by shape, treats emoji ZWJ/presentation as
  benign, and escalates invisible+decoder (eval/Function/atob/
  Buffer.from-base64) to a finding. Measured on a real dev machine: 68 raw
  matches tuned down to 0 findings + 5 reviewable warnings; every FP class
  (regex .exec(), lowercase function (, Buffer.concat, "evals" substring,
  session logs full of emoji) has a regression test. Project trees join
  through extract.WalkProjectFiles driven by ruleFileNames (the exact base
  names rules name): fake fonts (public/fonts/fa-solid-400.woff2),
  mathsymbol payloads and project .cursorrules/.mcp.json get their rules
  wherever they live, while the unicode engine stays gated to the fixed
  roots and rule-matched files — whole-tree content scanning is the noise
  the first real scan taught us to cut. Homoglyphs (internal/scripts):
  Latin+Cyrillic/Greek mixes in file names warn as masquerading, and an
  MCP package name that mixes scripts is the typosquat shape — it names a
  different package than it reads, so it is never queried and the osv
  warning says so.
- Node.js runtime (internal/audit/nodejs): audits installed node runtimes
  against the project's own security-release posts — the feed OSV and GHSA
  do not have (verified live: both reject a runtime ecosystem). 79 markdown
  posts live in the open-source nodejs/nodejs.org repo; one GitHub contents
  call lists them, raw CDN fetches the markdown (8 in parallel), Parse
  takes CVE+severity from each heading, affected release lines from the
  body (26.x/24.x/22.x) and the fixing release per line from the Downloads
  section only (titles mention versions too — that poisoned Fixed before
  the fixture caught it). Advisories are collapsed by CVE (highest fix
  wins), EOL lines are always affected with no fix to point to, and the
  feed is cached 7 days under <usercache>/devsec-audit/nodejs-advisories.
  json, best-effort like KEV. Identity gate: name node/nodejs from a
  runtime ecosystem (mise, nvm, asdf, homebrew) — an npm package called
  "node" is not the runtime.
- Runtime version managers (internal/extract/{nvm,asdf,volta,fnm} beside
  mise): every installed runtime version is a component. No exec anywhere:
  the managers' state IS the directory tree, read via the shared
  extract.VersionDirLines/RuntimesFromDirLines helpers. Roots: nvm
  ($NVM_DIR||~/.nvm/versions/node, nvm-windows %APPDATA%\nvm directly),
  asdf ($ASDF_DATA_DIR||~/.asdf/installs/<plugin>/<version>, all plugins,
  not just node), volta ($VOLTA_HOME||~/.volta/tools/image/node — version
  dirs WITHOUT a v prefix, %LOCALAPPDATA%\Volta on Windows), fnm
  ($FNM_DIR + per-OS data homes + ~/.fnm, node-versions/v<ver>). Layouts
  verified against documented real installs; nvm's fixture is the real
  listing of the reference machine. Audit-side identity gates on
  sbom.RuntimeEcosystems, never on ecosystem "go" (269 modules live there;
  the Go toolchain keeps its own stdlib case in eol). The eol fetch used to
  key cycles by the component-name map key ("node") while lookups asked for
  the product ("nodejs"): node EOL silently never fired — fetch keys by
  product value now and cachedFrom rejects incomplete caches.
- MCP config collector (internal/extract/mcp): every AI tool's MCP config
  in one collector — ~/.claude.json (mcpServers), claude_desktop_config.json,
  VS Code User/mcp.json (servers), opencode.json (mcp, command as array),
  codex config.toml ([mcp_servers.X], mini-TOML: single-line arrays only,
  which is all codex writes; the real fixture has quoted-key hooks tables
  the parser must skip). A PINNED npx/uvx server becomes a real npm/pypi
  package: OSV audits it with zero new code and normalize dedups it against
  lockfiles (sqz dedups across claude.json and codex on the reference
  machine). Remote urls, docker images, local binaries and UNPINNED
  packages land on ecosystem "mcp" (generic purl): osv skips them with a
  "no vulnerability feed" warning instead of silence — configured and
  visible, honestly not audited. Auditing an unpinned package would mean
  guessing its version; a registry resolver is the upgrade path. JSON is
  unmarshaled in two phases so the tool's own state in the same file never
  breaks MCP extraction. Project-scope .mcp.json files ride
  extract.WalkLockfiles: on the reference machine they surfaced FIVE
  plugin-shipped servers (~/.claude/plugins/marketplaces/*/external_
  plugins/*/.mcp.json) that ~/.claude.json alone never showed.
- Yarn (internal/extract/yarn): project dependencies from every yarn.lock
  under the home via the shared extract.WalkLockfiles (skip-list bounded:
  caches, OS trees, media). One parser covers classic AND Berry — they
  share the spec-header + version-line shape, only the version dialect
  differs (`version "x"` vs `version: x`); classic quotes specs only when
  scoped or multiple; Berry's __metadata is skipped; multiple ranges of
  one package resolve to ONE component. Emitted on the npm ecosystem:
  real purls, OSV audits with zero new code, normalize dedups against
  npm/pnpm/bun. WalkLockfiles skips ~/.bun: bun's install cache carries a
  yarn.lock per cached tarball, which once produced 960 phantom components
  and 233 CVE findings about nothing runnable.
- Homebrew (internal/extract/homebrew + internal/audit/homebrew): brew
  list --json --versions (Homebrew 4: plain --json=v2 is "needless", bare
  --json demands --versions) for formulae and casks; casks key on "token"
  and carry junk after the version's comma, revisions ride "_n" — both
  cleaned before comparing. Currency is the audit: no CVE feed exists for
  brew, so the source checks each package against formulae.brew.sh
  (per-formula/cask JSON, 8 in parallel, cached 7 days) and flags
  installed-behind-current as BREW-OUTDATED-<name> with the upgrade as the
  fix. Verified against ground truth on the reference machine: brew
  outdated reports 0 and so does the source; casks the API genuinely does
  not know (doppler, fresh) get not-found warnings, an unreachable API
  gets one blind warning. internal/version holds the shared dotted-numeric
  compare (nodejs refactored onto it).
- Maven/Gradle (internal/extract/{maven,gradle}): JVM artifacts with no
  exec and no tool binaries. Maven walks ~/.m2/repository for
  <artifact>-<version>.pom.properties (SUFFIX walk: maven prefixes the
  file names; an exact-name walk finds nothing — a test caught it), gated
  to /.m2/ because jars all over the disk embed pom.properties for other
  software's deps; the fixture is the real file inside
  commons-io-2.15.1.jar from Maven Central. Gradle reads the module cache
  (files-2.1/<group-with-dots>/<artifact>/<version> — the group is ONE
  dotted directory, unlike m2's nested slashes; a test caught that too)
  and every project gradle.lockfile ("group:artifact:version=confs").
  BOTH emit the maven ecosystem on purpose: a JVM artifact's purl is
  pkg:maven/group/artifact@version, which OSV answers; purlType's
  "gradle" mapping would produce un-queryable pkg:gradle purls, and
  normalize dedups m2-installed and gradle-cached coordinates.
- Six small collectors (internal/extract/{apk,rpm,poetry,pub,rustup,sdkman}):
  apk parses /lib/apk/db/installed (plain text, no binary) and stamps the
  namespace "alpine:v<VERSION_ID>" — Alpine's OSV records are keyed by
  the vbranch, and purl queries translate to a bare "alpine" namespace
  that matches NOTHING (verified live: ecosystem+namespace answers,
  every purl form is empty; the osv source carries an apk special-case
  like vscode's). No vbranch, no collection: un-auditable. rpm runs
  rpm -qa --queryformat NAME\tEVR and maps /etc/os-release ids to the
  OSV purl slugs verified against the API (rocky-linux, almalinux,
  redhat, suse, opensuse — "rocky" plain does not answer, "almalinux"
  does); fedora and friends yield nothing, no feed. poetry.lock rides
  WalkLockfiles with a [[package]] mini-TOML (emits poetry→pypi purls,
  dedup against pip/uv). pubspec.lock emits the pub ecosystem (purl type
  pub, OSV indexes Pub; sdk-sourced packages like flutter carry
  placeholder versions and are skipped). rustup toolchains
  (~/.rustup/toolchains, channels like "stable" skipped: a moving
  target cannot match a feed) and sdkman candidates
  (~/.sdkman/candidates/<tool>/<version>) feed the EOL source via
  sbom.RuntimeEcosystems and products: rust, java→eclipse-temurin,
  maven→apache-maven, gradle, kotlin.
- JetBrains IDE plugins (internal/extract/jetbrains +
  internal/audit/jetbrains): every product dir under JetBrains app data
  (IntelliJIdea2024.3, AndroidStudio... — product dirs carry a year) holds
  plugins/<name>/lib/*.jar; the jar carrying META-INF/plugin.xml is the
  descriptor (smallest jar first — bundled libraries dwarf it), read with
  archive/zip + encoding/xml, no exec. The Marketplace id (xml id) and
  version become the component. Currency is the audit, like homebrew:
  the marketplace's update-check endpoint (plugins/list?pluginId=<xmlId>,
  the one IDEs themselves use — the JSON api needs the NUMERIC id the
  disk never has) answers a full history whose FIRST <version> is the
  current release; the reader stops at the first match instead of
  buffering hundreds of KB. Cached 7 days; unpublished plugins and an
  unreachable marketplace warn, never silence. cursor and windsurf are
  NOT stubs: their extensions flow through the vscode collector (the VS
  Code family shares the extension layout, the .cursor/.windsurf dirs
  and the Marketplace id identity — see vscode dirs). zed stays a stub:
  its registry ids do not map to the VSCode ecosystem and its layout
  has no fixture source yet.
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

## Silent-failure contract

Three silent failures surfaced within two days of real-machine scanning:
the Go stdlib package was collected after the errgroup context died (never
reached the SBOM), EOL cycles were keyed by the component-name map key
("node") while lookups asked for the product ("nodejs"), and the eol tests
talked to the REAL endoflife.date through an httptest.Server.Client() for
years — fixtures unused, assertions passing on live-data luck. Same root
cause everywhere: best-effort sources make a broken pipeline and a clean
machine indistinguishable. The contract:

- Every audit source ships ONE end-to-end test: canned SBOM in, expected
  finding out, feed served from testdata or a local server. Parser unit
  tests do not catch key mismatches, identity gates or plumbing.
- A blind source WARNS instead of staying silent: components in its scope
  but feed unreachable or product data missing (eol and nodejs do;
  enrichment-only sources like KEV/EPSS may stay silent, they add flags).
  "0 findings" must mean "we checked and it is clean", never "we could
  not look".
- httptest.Server.Client() does NOT rewrite request URLs. Any test whose
  code builds absolute URLs must make those URLs package vars and point
  them at the test server, or the test silently exercises the live
  service (recordsBase, postsURL and postBase are vars for exactly this).
- Tests that touch caches or the user config dir redirect HOME (and
  XDG_CACHE_HOME) first: fetch code writes whatever the test server
  serves into the real cache otherwise.
- "Verified live" claims live in tests, not comments. The go collector
  comment said "verified live: ~90 entries for 1.21" while the stdlib
  component never reached the SBOM: the query was verified, the wiring
  was not.
- Caches carry their own shape: cachedFrom rejects a cache missing any
  current product, so a stale or shape-changed cache self-heals into a
  fresh fetch instead of shadowing it.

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
- `go build ./...` works now that build/ios is gone; `task build` also works.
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



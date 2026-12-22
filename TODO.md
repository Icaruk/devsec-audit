# TODO

Roadmap of what is left after the coverage expansion. Everything below
was scoped with the project rule: **inventory only what can be audited**
— every item names its feed or it does not get built.

## Collectors

- [ ] **swift** (stub) — `Package.resolved` → GIT-range advisories via the
      existing repo-tag mechanism (`internal/audit/osv/repo.go`). The
      lockfile carries `repositoryURL` + resolved version, so no identity
      table is needed.
- [ ] **zed** (stub, blocked) — registry ids do not map to the VSCode
      ecosystem and there is no fixture source on any machine yet. Needs
      its own identity work before a collector makes sense.

## Binaries (the big native gap)

- [ ] **Collector**: ELF (linux) + Mach-O (macOS) + PE (windows), read-only
      via stdlib `debug/buildinfo` — no exec, cross-OS with one call.
      Roots: PATH dirs + `~/.local/bin` / `/usr/local/bin` /
      `/opt/homebrew/bin` / `%LOCALAPPDATA%\Microsoft\WindowsApps`.
      Go binaries → module purls → OSV (kubectl, terraform... audit for
      free). Non-Go binaries without metadata: not inventoried (rule).
- [ ] **GUI apps**: macOS `/Applications` + `~/Applications` `Info.plist`;
      Linux `.desktop` files (`/usr/share/applications`,
      `~/.local/share/applications`); Windows: Program Files walk (no
      `.lnk` parsing — YAGNI until it bites). Only apps with a feed in the
      curated map (browsers: Google versionhistory / product-details
      Mozilla; OSS apps: GIT-range) get inventoried.
- [ ] **Currency source** for mapped apps: installed version vs latest
      upstream (pattern: `internal/audit/eol`).

## malfile

- [ ] **Public IOC sync**: harvest indicators into the rules file from
      public sources — Elastic protections-artifacts (Shai-Hulud & co),
      Neo23x0/signature-base, Datadog Security Labs writeups,
      abuse.ch URLhaus/ThreatFox for C2 domains. Attribution metadata
      (`source:`) on every rule; no YARA engine (cgo breaks the
      CGO_ENABLED=0 builds).
- [ ] **Registry resolver for unpinned MCP servers**: resolve latest from
      the npm/PyPI registries at collect time so unpinned servers become
      auditable too (upgrade path noted in `internal/extract/mcp`).

## Verification

- [ ] **`task test:container`** — everything new (malfile, nodejs,
      homebrew, jetbrains, mcp, yarn, version managers) is only verified
      on macOS; the container is the Linux reality check.
- [ ] **`task test:host`** on a Windows machine — the rpm/apk/scoop/
      winget/registry paths have zero Windows coverage.
- [ ] **launchd scheduling** — the agent runs are manual `one_time`:
      without cadence nothing detects what is installed between runs.

## Nice to have

- [ ] NVD/CPE matching for native closed-source apps (Xcode has no
      programmable CVE feed; NVD CPE is noisy — only if a real need shows
      up).
- [ ] Chromium-family extensions (Vivaldi/Brave/Edge): no public blocklist
      and no store API — skip unless currency-by-store-version becomes
      worth it.

// Package osv matches components against OSV.dev, which aggregates GHSA,
// RustSec, Go vulndb, PyPA, RubySec, distro trackers and many more.
package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/devsec-audit/devsec-audit/internal/audit"
	"github.com/devsec-audit/devsec-audit/internal/cache"
	"github.com/devsec-audit/devsec-audit/internal/report"
	"github.com/devsec-audit/devsec-audit/internal/sbom"
	"golang.org/x/sync/errgroup"
)

// Endpoint is the OSV.dev query API.
const Endpoint = "https://api.osv.dev/v1/query"

// New returns the OSV source.
func New() audit.Source { return Source{} }

// Source queries OSV.dev, one request per component.
type Source struct {
	Client      *http.Client // nil = default (keep-alive, HTTP/2)
	Endpoint    string       // "" = Endpoint
	Concurrency int          // 0 = defaultConcurrency
	Cache       *cache.Cache // nil = the one Configure opened, if any
}

func (Source) Name() string { return "osv" }

// DefaultCacheTTL is how long a cached answer is trusted when nothing says
// otherwise. OSV advisories are edited in place (the `modified` field), so
// this is the trade-off between re-asking and missing a fresh advisory.
const DefaultCacheTTL = 24 * time.Hour

var (
	storeMu   sync.Mutex
	store     *cache.Cache
	storePath string
	storeTTL  time.Duration
)

// Configure opens the default cache (TTL 0 disables it; path "" is
// <user cache dir>/devsec-audit/osv.db). Called once by the pipeline runner;
// repeated calls have no effect, so a long-running GUI opens the DB once.
func Configure(ttl time.Duration, path string) {
	storeMu.Lock()
	defer storeMu.Unlock()
	if store != nil || ttl <= 0 {
		return
	}
	if path == "" {
		dir, err := os.UserCacheDir()
		if err != nil {
			return
		}
		path = filepath.Join(dir, "devsec-audit", "osv.db")
	}
	c, err := cache.Open(path, ttl)
	if err != nil {
		return // a cache that cannot open must not fail the scan
	}
	store, storePath, storeTTL = c, path, ttl
}

// defaultCache returns the configured cache, or nil.
func defaultCache() *cache.Cache {
	storeMu.Lock()
	defer storeMu.Unlock()
	return store
}

// defaultConcurrency is how many queries are in flight at once. OSV has no
// rate limit; this is about being a good citizen, not a ceiling.
const defaultConcurrency = 24

// newClient returns a client that REUSES connections. Go's default keeps
// only 2 idle connections per host, so with several queries in flight most
// requests pay a fresh TLS handshake to api.osv.dev. This was the largest
// single cost of a scan.
func newClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          128,
			MaxIdleConnsPerHost:   64,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		},
	}
}

// Audit queries OSV for every component, several at a time. It is
// best-effort: a failing query for one component is skipped, not fatal.
func (s Source) Audit(ctx context.Context, bom *sbom.SBOM) (audit.Result, error) {
	client := s.Client
	if client == nil {
		client = newClient()
	}
	endpoint := s.Endpoint
	if endpoint == "" {
		endpoint = Endpoint
	}
	limit := s.Concurrency
	if limit == 0 {
		limit = defaultConcurrency
	}
	store := s.Cache
	if store == nil {
		store = defaultCache()
	}

	var (
		mu  sync.Mutex
		all []report.Finding
		ws  []report.Warning
	)
	warn := func(c sbom.Component, reason string) {
		mu.Lock()
		ws = append(ws, report.Warning{Component: c.PURL, Reason: reason})
		mu.Unlock()
	}
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(limit)

	// VS Code repo identity, phase 1: for every extension that declares a
	// GitHub repository, list its tags (4 at a time) and collect the
	// commits of the installed version's tags. GIT-range advisories only
	// answer to {"commit": <sha>} queries; querying the CLI tag of a
	// monorepo would blame the CLI's CVEs, hence the vscode- tag filter.
	// Whatever cannot be checked (no repo, outside GitHub, private or gone)
	// becomes a warning: same UX as Icaruk/safe-extension-updater.
	type commitQuery struct {
		comp sbom.Component
		sha  string
	}
	var (
		cqMu           sync.Mutex
		cqs            []commitQuery
		tags           = map[string]map[string]string{}
		tagsG, tagsCtx = errgroup.WithContext(ctx)
	)
	tagsG.SetLimit(4)
	for _, c := range bom.Components {
		if c.Ecosystem != "vscode" {
			continue
		}
		c := c
		slug := repoSlug(c.Repo)
		if c.Repo == "" {
			warn(c, "no source repository declared: advisories filed against the repository could not be checked")
			continue
		}
		if slug == "" {
			warn(c, "source repository is not on GitHub: advisories filed against the repository could not be checked")
			continue
		}
		tagsG.Go(func() error {
			cqMu.Lock()
			list, ok := tags[slug]
			cqMu.Unlock()
			if !ok {
				list = fetchRepoTags(tagsCtx, client, slug)
				cqMu.Lock()
				tags[slug] = list
				cqMu.Unlock()
				if list == nil {
					// Non-200: private, gone or renamed — indistinguishable
					// without a token. Say so instead of staying silent.
					warn(c, "source repository is private or gone: the extension could not be verified against its repository")
					return nil
				}
			}
			cqMu.Lock()
			for _, sha := range tagShas(extensionTags(list), c.Version) {
				cqs = append(cqs, commitQuery{comp: c, sha: sha})
			}
			cqMu.Unlock()
			return nil
		})
	}
	_ = tagsG.Wait()
	for _, q := range cqs {
		q := q
		key := endpoint + "|commit:" + q.sha
		if fs, ok := store.Get(key); ok {
			mu.Lock()
			all = append(all, fs...)
			mu.Unlock()
			continue
		}
		g.Go(func() error {
			fs, err := s.query(ctx, client, endpoint, q.comp, q.sha)
			if err != nil {
				return nil
			}
			// Keep a GIT-range finding only when its advisory is really
			// filed against this repo; a fetch failure fails open.
			kept := fs[:0]
			slug := repoSlug(q.comp.Repo)
			for _, f := range fs {
				body, err := s.entry(ctx, client, endpoint, f.ID)
				if err != nil {
					kept = append(kept, f)
					continue
				}
				repos := entryRepos(body)
				if len(repos) == 0 || repos[slug] {
					kept = append(kept, f)
				}
			}
			_ = store.Put(key, kept)
			mu.Lock()
			all = append(all, kept...)
			mu.Unlock()
			return nil
		})
	}

	for _, c := range bom.Components {
		c := c
		// OSV has no data for most "generic" purls: winget, scoop, mise,
		// browsers. Asking anyway costs a request each and always comes
		// back empty; the UI labels those "Not audited". VS Code extensions
		// are the exception: OSV files OpenSSF malicious-package entries
		// for them under the "VSCode" ecosystem, keyed by the Marketplace
		// id (publisher.name), which is exactly this component's Name.
		// MCP servers on the generic purl are remote urls, docker images,
		// local binaries, homoglyph-named or unresolvable packages: they
		// get a warning, not silence (the silent-failure contract).
		// Unpinned npm/pypi packages are resolved at collect time (the mcp
		// resolver) and audited as real packages, so they no longer land
		// here.
		// ponytail: findings filed against the source REPO (GIT ranges,
		// keyed by tag commit) stay invisible here; that identity needs
		// repo tag + commit lookups, pattern in Icaruk/safe-extension-updater.
		if strings.HasPrefix(c.PURL, "pkg:generic/") && c.Ecosystem != "vscode" {
			if c.Ecosystem == "mcp" {
				warn(c, "MCP server with no vulnerability feed (remote url, docker image, local binary, unpinned or homoglyph-named package): configured but not audited — "+strings.Join(c.Sources, "; "))
			}
			continue
		}
		// Endpoint-scoped key: a fake server in a test must never read the
		// real cache, and two endpoints are two different answers.
		key := endpoint + "|" + c.PURL
		if fs, ok := store.Get(key); ok {
			mu.Lock()
			all = append(all, fs...)
			mu.Unlock()
			continue
		}
		g.Go(func() error {
			fs, err := s.query(ctx, client, endpoint, c, "")
			if err != nil {
				return nil
			}
			_ = store.Put(key, fs)
			mu.Lock()
			all = append(all, fs...)
			mu.Unlock()
			return nil
		})
	}
	_ = g.Wait()
	return audit.Result{Findings: dedupe(all), Warnings: ws}, nil
}

// dedupe collapses repeated findings: the same advisory can answer the
// purl query and the repo-identity commit queries. First copy wins.
func dedupe(fs []report.Finding) []report.Finding {
	seen := map[[2]string]bool{}
	out := fs[:0]
	for _, f := range fs {
		k := [2]string{f.Component, f.ID}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
}

func (s Source) query(ctx context.Context, client *http.Client, endpoint string, c sbom.Component, commit string) ([]report.Finding, error) {
	// The purl is the identity for everything with a real purl type. VS Code
	// extensions have none: they match by Marketplace id under the VSCode
	// ecosystem, where the version rides top-level (a purl carries its own).
	// A non-empty commit switches to the repository identity: GIT-range
	// advisories only answer to a commit query.
	payload := map[string]any{"package": map[string]string{"purl": c.PURL}}
	if commit != "" {
		payload = map[string]any{"commit": commit}
	} else if c.Ecosystem == "vscode" {
		payload = map[string]any{
			"package": map[string]string{"name": c.Name, "ecosystem": "VSCode"},
			"version": c.Version,
		}
	} else if c.Ecosystem == "apk" {
		// Alpine records are keyed by the vbranch in the namespace
		// ("alpine:v3.19"): a purl query translates to a bare "alpine"
		// namespace and misses everything (verified live). The component
		// carries the branch in its namespace already.
		payload = map[string]any{
			"package": map[string]string{"ecosystem": "Alpine", "namespace": c.Namespace, "name": c.Name},
			"version": c.Version,
		}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("osv: %s", resp.Status)
	}
	return Parse(resp.Body, c.PURL, c.Version)
}

// entry fetches one advisory's full record (the query response is trimmed).
func (s Source) entry(ctx context.Context, client *http.Client, endpoint, id string) ([]byte, error) {
	url := strings.TrimSuffix(endpoint, "/query") + "/vulns/" + id
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("osv: %s", resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

// Package jetbrains (audit source) checks installed IDE plugins against
// their current marketplace version. There is no CVE feed for JetBrains
// plugins; the honest auditable signal is currency, like homebrew: a
// plugin behind its current release is missing fixes. The marketplace's
// update-check endpoint (plugins/list?pluginId=<xmlId> — the one the IDEs
// themselves use) accepts the xml id that plugin.xml carries; the FIRST
// <version> in the response is the current release. A plugin the
// marketplace does not know and an unreachable marketplace both produce
// warnings, never silence — the silent-failure contract.
package jetbrains

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"github.com/devsec-audit/devsec-audit/internal/audit"
	"github.com/devsec-audit/devsec-audit/internal/report"
	"github.com/devsec-audit/devsec-audit/internal/sbom"
	"github.com/devsec-audit/devsec-audit/internal/version"
	"golang.org/x/sync/errgroup"
)

// defaultMarketplace is the update-check endpoint; a var so tests point
// it at a local server (httptest clients do not rewrite URLs).
var defaultMarketplace = "https://plugins.jetbrains.com/plugins/list?pluginId="

// DefaultTTL: plugin releases move weekly-ish on the marketplace.
const DefaultTTL = 7 * 24 * time.Hour

const fetchLimit = 4

// New returns the JetBrains plugin currency source.
func New() audit.Source { return Source{} }

// Source audits jetbrains components against the marketplace.
type Source struct {
	Client *http.Client // nil = default
}

func (Source) Name() string { return "jetbrains" }

var currentVersion = regexp.MustCompile(`<version>([^<]+)</version>`)

func (s Source) Audit(ctx context.Context, bom *sbom.SBOM) (audit.Result, error) {
	var comps []sbom.Component
	for _, c := range bom.Components {
		if c.Ecosystem == "jetbrains" {
			comps = append(comps, c)
		}
	}
	if len(comps) == 0 {
		return audit.Result{}, nil
	}
	client := s.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	latest := s.fetchLatest(ctx, client, comps)
	if len(latest) == 0 {
		// Blind, and plugins are in scope: warn once, never silence.
		return audit.Result{Warnings: []report.Warning{{
			Component: "jetbrains",
			Reason:    fmt.Sprintf("JetBrains marketplace unreachable: %d plugin(s) not checked for currency", len(comps)),
		}}}, nil
	}

	var (
		fs []report.Finding
		ws []report.Warning
	)
	seen := map[string]bool{}
	for _, c := range comps {
		cur, ok := latest[c.Name]
		if !ok {
			ws = append(ws, report.Warning{
				Component: c.PURL,
				Reason:    "not found in the JetBrains marketplace (unpublished, renamed or id mismatch): currency not judged",
			})
			continue
		}
		if !version.Less(c.Version, cur) {
			continue
		}
		id := "JETBRAINS-OUTDATED-" + c.Name
		if seen[id] {
			continue // one advisory per plugin per scan
		}
		seen[id] = true
		fs = append(fs, report.Finding{
			ID:           id,
			Source:        "jetbrains",
			Component:     c.PURL,
			Severity:      report.SeverityLow,
			Summary:       fmt.Sprintf("plugin %s %s is behind the marketplace's %s — releases carry fixes; update the plugin", c.Name, c.Version, cur),
			FixedVersion:  cur,
			References:    []string{"https://plugins.jetbrains.com/"},
		})
	}
	return audit.Result{Findings: fs, Warnings: ws}, nil
}

// fetchLatest resolves the current version of every plugin, in parallel,
// with a 7-day cache.
func (s Source) fetchLatest(ctx context.Context, client *http.Client, comps []sbom.Component) map[string]string {
	cachePath, cacheErr := cachePath()
	if cacheErr == nil {
		if m := cachedLatest(cachePath); m != nil {
			return m
		}
	}

	var (
		mu      sync.Mutex
		latest  = map[string]string{}
		present = map[string]bool{}
	)
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(fetchLimit)
	for _, c := range comps {
		c := c
		if present[c.Name] {
			continue
		}
		present[c.Name] = true
		g.Go(func() error {
			// Parsing inside the goroutine: after g.Wait the errgroup
			// context is dead (the go collector's day-one bug).
			cur, ok := fetchCurrent(gctx, client, defaultMarketplace+c.Name)
			if !ok {
				return nil // 404: the caller warns, never invents a version
			}
			mu.Lock()
			latest[c.Name] = cur
			mu.Unlock()
			return nil
		})
	}
	_ = g.Wait()

	if len(latest) > 0 && cacheErr == nil {
		_ = os.MkdirAll(filepath.Dir(cachePath), 0o755)
		if b, err := json.Marshal(latest); err == nil {
			_ = os.WriteFile(cachePath, b, 0o644)
		}
	}
	return latest
}

// fetchCurrent asks the marketplace for one plugin's current version. The
// response is a full version history (hundreds of KB): the first
// <version> belongs to the newest entry, so the reader stops at the first
// match instead of buffering the document.
func fetchCurrent(ctx context.Context, client *http.Client, url string) (string, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", false
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", false
	}
	buf := make([]byte, 64<<10)
	n, _ := io.ReadFull(resp.Body, buf) // the newest entry sits in the first KBs
	if m := currentVersion.FindSubmatch(buf[:n]); m != nil {
		return string(m[1]), true
	}
	return "", false
}

type cachedDoc struct {
	FetchedAt time.Time         `json:"fetched_at"`
	Latest    map[string]string `json:"latest"`
}

func cachedLatest(path string) map[string]string {
	st, err := os.Stat(path)
	if err != nil || time.Since(st.ModTime()) > DefaultTTL {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var c cachedDoc
	if json.Unmarshal(b, &c) != nil || time.Since(c.FetchedAt) > DefaultTTL {
		return nil
	}
	return c.Latest
}

func cachePath() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "devsec-audit", "jetbrains-latest.json"), nil
}

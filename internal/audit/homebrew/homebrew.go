// Package homebrew (audit source) checks installed brew formulae and
// casks against their current versions on formulae.brew.sh. There is no
// CVE feed for brew packages (OSV has no ecosystem); the honest auditable
// signal is currency: formulae bump for security fixes, so an installed
// version behind the current one is missing patches. A package missing
// from the API (renamed, removed, or a cask the API does not know) and an
// unreachable API both produce warnings, never silence — the
// silent-failure contract.
package homebrew

import (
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
	"github.com/devsec-audit/devsec-audit/internal/report"
	"github.com/devsec-audit/devsec-audit/internal/sbom"
	"github.com/devsec-audit/devsec-audit/internal/version"
	"golang.org/x/sync/errgroup"
)

// defaultAPIBase is the formulae.brew.sh API; a var so tests point it at
// a local server (httptest clients do not rewrite URLs).
var defaultAPIBase = "https://formulae.brew.sh/api"

// DefaultTTL: formulae bump daily-ish; a week is the honest freshness for
// a currency signal on dev machines.
const DefaultTTL = 7 * 24 * time.Hour

const fetchLimit = 8

// New returns the homebrew currency source.
func New() audit.Source { return Source{} }

// Source audits brew components against formulae.brew.sh.
type Source struct {
	Client *http.Client // nil = default
}

func (Source) Name() string { return "homebrew" }

func (s Source) Audit(ctx context.Context, bom *sbom.SBOM) (audit.Result, error) {
	var comps []sbom.Component
	for _, c := range bom.Components {
		if c.Ecosystem == "homebrew" {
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
		// Blind, and packages are in scope: warn once, never silence. All
		// fetches failing means the API is unreachable — not that 128
		// formulae were renamed in one scan.
		return audit.Result{Warnings: []report.Warning{{
			Component: "homebrew",
			Reason:    fmt.Sprintf("formulae.brew.sh unreachable: %d brew package(s) not checked for currency", len(comps)),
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
				Reason:    "not found in the Homebrew API (renamed or removed upstream): currency not judged",
			})
			continue
		}
		if !version.Less(c.Version, cur) {
			continue
		}
		id := "BREW-OUTDATED-" + c.Name
		if seen[id] {
			continue // one advisory per package per scan
		}
		seen[id] = true
		fs = append(fs, report.Finding{
			ID:           id,
			Source:        "homebrew",
			Component:     c.PURL,
			Severity:      report.SeverityLow,
			Summary:       fmt.Sprintf("brew %s %s is behind the current %s — formulae bump for security fixes; brew upgrade %s", c.Name, c.Version, cur, c.Name),
			FixedVersion:  cur,
			References:    []string{"https://formulae.brew.sh/formula/" + c.Name},
		})
	}
	return audit.Result{Findings: fs, Warnings: ws}, nil
}

// fetchLatest resolves the current version of every component, in
// parallel, with a 7-day cache. Formulae answer versions.stable, casks
// answer version (with trailing junk after a comma).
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
		endpoint := "formula"
		if len(c.Sources) > 0 && strings.Contains(strings.Join(c.Sources, ";"), "cask") {
			endpoint = "cask"
		}
		g.Go(func() error {
			// Parsing inside the goroutine: after g.Wait the errgroup
			// context is dead (the go collector's day-one bug).
			cur, ok := fetchCurrent(gctx, client, defaultAPIBase, endpoint, c.Name)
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

type cachedDoc struct {
	FetchedAt time.Time        `json:"fetched_at"`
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

// fetchCurrent asks the API for one package's current version. Formulae
// and casks have different endpoints and shapes.
func fetchCurrent(ctx context.Context, client *http.Client, base, endpoint, name string) (string, bool) {
	url := fmt.Sprintf("%s/%s/%s.json", base, endpoint, name)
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
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", false
	}
	if endpoint == "cask" {
		var cask struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(body, &cask) != nil {
			return "", false
		}
		// Cask versions carry junk after the comma ("3.39.16,6jfPuXZimW,a").
		return strings.TrimSpace(strings.SplitN(cask.Version, ",", 2)[0]), cask.Version != ""
	}
	var formula struct {
		Versions struct {
			Stable string `json:"stable"`
		} `json:"versions"`
	}
	if json.Unmarshal(body, &formula) != nil {
		return "", false
	}
	return formula.Versions.Stable, formula.Versions.Stable != ""
}

func cachePath() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "devsec-audit", "homebrew-latest.json"), nil
}


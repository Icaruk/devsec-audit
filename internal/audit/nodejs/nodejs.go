// Package nodejs audits installed Node.js runtimes against the Node.js
// project's own security releases. The posts are fetched from the
// open-source nodejs.org repo (one GitHub API call for the listing, raw
// CDN for the markdown) and cached 7 days. Best-effort like KEV: no feed,
// no findings, never a failed scan.
package nodejs

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/devsec-audit/devsec-audit/internal/audit"
	"github.com/devsec-audit/devsec-audit/internal/report"
	"github.com/devsec-audit/devsec-audit/internal/sbom"
	"golang.org/x/sync/errgroup"
)

const (
	// defaultPostsURL lists every vulnerability post in the nodejs.org repo.
	defaultPostsURL = "https://api.github.com/repos/nodejs/nodejs.org/contents/apps/site/pages/en/blog/vulnerability"
	// defaultPostBase is the raw markdown CDN: no API rate limits there.
	defaultPostBase = "https://raw.githubusercontent.com/nodejs/nodejs.org/main/apps/site/pages/en/blog/vulnerability/"

	// DefaultTTL: the feed moves monthly at most.
	DefaultTTL = 7 * 24 * time.Hour

	fetchLimit  = 8 // posts fetched in parallel
	maxPostSize = 1 << 20
)

// postsURL/postBase are vars so tests can point them at a local server
// instead of the real CDN.
var (
	postsURL = defaultPostsURL
	postBase = defaultPostBase
)

// New returns the Node.js runtime advisory source.
func New() audit.Source { return Source{} }

// Source audits Node.js runtime components against nodejs.org posts.
type Source struct {
	Client *http.Client // nil = default
}

func (Source) Name() string { return "nodejs" }

// Identity gate: sbom.RuntimeEcosystems — the shared set of ecosystems
// that install runtimes. An npm package that happens to be called "node"
// is not the runtime.

var severityRank = map[string]string{
	"critical": report.SeverityCritical,
	"high":     report.SeverityHigh,
	"medium":   report.SeverityMedium,
	"low":      report.SeverityLow,
}

// Audit matches every Node runtime in the SBOM against the collapsed feed.
func (s Source) Audit(ctx context.Context, bom *sbom.SBOM) (audit.Result, error) {
	var runtimes []sbom.Component
	for _, c := range bom.Components {
		if (c.Name == "node" || c.Name == "nodejs") && sbom.RuntimeEcosystems[c.Ecosystem] {
			runtimes = append(runtimes, c)
		}
	}
	if len(runtimes) == 0 {
		return audit.Result{}, nil
	}
	advs := s.advisories(ctx)
	if len(advs) == 0 {
		// Blind, and runtimes are in scope: warn, never stay silent. A
		// broken feed and a clean machine must not look the same.
		return audit.Result{Warnings: []report.Warning{{
			Component: "node",
			Reason: fmt.Sprintf("nodejs security-release feed unavailable: %d node runtime(s) not audited for CVEs",
				len(runtimes)),
		}}}, nil
	}

	var fs []report.Finding
	for _, c := range runtimes {
		for _, a := range advs {
			if !a.Affected(c.Version) {
				continue
			}
			sev := severityRank[a.Severity]
			if sev == "" {
				sev = report.SeverityMedium
			}
			summary := a.Title + " — Node.js runtime advisory from the project's security releases"
			fs = append(fs, report.Finding{
				ID:           a.CVE,
				Source:        "nodejs",
				Component:     c.PURL,
				Severity:      sev,
				Summary:       summary,
				FixedVersion:  a.FixFor(c.Version), // empty on an EOL line
				References:    []string{"https://nodejs.org/en/blog/vulnerability/" + a.Post},
			})
		}
	}
	return audit.Result{Findings: fs}, nil
}

type cachedFeed struct {
	FetchedAt  time.Time  `json:"fetched_at"`
	Advisories []Advisory `json:"advisories"`
}

// advisories returns the collapsed feed, from cache when fresh, fetched
// from the nodejs.org repo otherwise. Every failure returns nil.
func (s Source) advisories(ctx context.Context) []Advisory {
	if path, err := cachePath(); err == nil {
		if c := cachedFeedFrom(path); c != nil {
			return c
		}
	}
	client := s.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}

	slugs := listPosts(ctx, client)
	if len(slugs) == 0 {
		return nil
	}

	var (
		mu   sync.Mutex
		advs []Advisory
	)
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(fetchLimit)
	for _, slug := range slugs {
		slug := slug
		g.Go(func() error {
			// Parsing happens inside the goroutine on purpose: after
			// g.Wait() the errgroup context is canceled, and the go
			// collector lost its toolchain package exactly that way.
			body, ok := get(gctx, client, postBase+url.PathEscape(slug)+".md", maxPostSize)
			if !ok {
				return nil // one unreadable post never fails the feed
			}
			found := Parse(body, slug)
			mu.Lock()
			advs = append(advs, found...)
			mu.Unlock()
			return nil
		})
	}
	_ = g.Wait()
	if len(advs) == 0 {
		return nil
	}
	advs = Collapse(advs)
	if path, err := cachePath(); err == nil {
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		if b, err := json.Marshal(cachedFeed{FetchedAt: time.Now().UTC(), Advisories: advs}); err == nil {
			_ = os.WriteFile(path, b, 0o644)
		}
	}
	return advs
}

// listPosts returns the post slugs from the GitHub contents API. One call
// per cache refresh: well inside the 60/h unauthenticated budget.
func listPosts(ctx context.Context, client *http.Client) []string {
	body, ok := get(ctx, client, postsURL, 8<<20)
	if !ok {
		return nil
	}
	var files []struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(body, &files) != nil {
		return nil
	}
	var slugs []string
	for _, f := range files {
		if name := f.Name; len(name) > 3 && name[len(name)-3:] == ".md" {
			slugs = append(slugs, name[:len(name)-3])
		}
	}
	return slugs
}

func get(ctx context.Context, client *http.Client, url string, limit int64) ([]byte, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return nil, false
	}
	return b, true
}

func cachedFeedFrom(path string) []Advisory {
	st, err := os.Stat(path)
	if err != nil || time.Since(st.ModTime()) > DefaultTTL {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var c cachedFeed
	if json.Unmarshal(b, &c) != nil || time.Since(c.FetchedAt) > DefaultTTL {
		return nil
	}
	return c.Advisories
}

func cachePath() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "devsec-audit", "nodejs-advisories.json"), nil
}

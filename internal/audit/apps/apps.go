// Package apps checks the installed GUI applications against their
// upstream version feeds: browsers patch weekly and self-update only when
// launched, so a stale browser is unpatched browser. There is no CVE
// feed keyed on installed GUI builds; the honest auditable signal is
// currency, the same one the homebrew source gives brew packages:
// installed version behind the current upstream release.
//
// Feeds: Google's versionhistory API for Chrome, Mozilla product-details
// for Firefox, and repository tags (git-over-HTTP, no API quota) for the
// OSS apps whose releases are tagged (Brave, OBS Studio). All verified
// live before being wired.
package apps

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sync"
	"time"

	"github.com/devsec-audit/devsec-audit/internal/audit"
	"github.com/devsec-audit/devsec-audit/internal/audit/osv"
	"github.com/devsec-audit/devsec-audit/internal/report"
	"github.com/devsec-audit/devsec-audit/internal/sbom"
	"github.com/devsec-audit/devsec-audit/internal/version"
	"golang.org/x/sync/errgroup"
)

// Feed endpoints are vars so tests point them at local servers.
var (
	versionHistoryBase = "https://versionhistory.googleapis.com/v1/chrome/platforms/%s/channels/stable/versions/all/releases?filter=endtime=none&order_by=starttime+desc&pageSize=5"
	mozillaVersionsURL = "https://product-details.mozilla.org/1.0/firefox_versions.json"
)

// DefaultTTL: browsers ship weekly; a week is the honest freshness.
const DefaultTTL = 7 * 24 * time.Hour

// New returns the apps currency source.
func New() audit.Source { return Source{} }

// Source audits apps components against upstream feeds.
type Source struct {
	Client *http.Client // nil = default
}

func (Source) Name() string { return "apps" }

// referenceURL is what a finding cites per app.
var referenceURL = map[string]string{
	"chrome":  "https://chromereleases.googleblog.com/",
	"firefox": "https://www.mozilla.org/firefox/",
	"brave":   "https://github.com/brave/brave-browser/releases",
	"obs":     "https://github.com/obsproject/obs-studio/releases",
}

// Audit compares installed apps with their upstream current version.
func (s Source) Audit(ctx context.Context, bom *sbom.SBOM) (audit.Result, error) {
	var comps []sbom.Component
	for _, c := range bom.Components {
		if c.Ecosystem == "apps" {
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
	names := make([]string, 0, len(comps))
	for _, c := range comps {
		names = append(names, c.Name)
	}
	latest := s.fetchLatest(ctx, client, names)
	if len(latest) == 0 {
		return audit.Result{Warnings: []report.Warning{{
			Component: "apps",
			Reason:    fmt.Sprintf("upstream feeds unreachable: %d app(s) not checked for currency", len(comps)),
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
				Reason:    "no version answer from this app's upstream feed: currency not judged",
			})
			continue
		}
		if !version.Less(c.Version, cur) {
			continue
		}
		id := "APP-OUTDATED-" + c.Name
		if seen[id] {
			continue
		}
		seen[id] = true
		fs = append(fs, report.Finding{
			ID:           id,
			Source:       "apps",
			Component:    c.PURL,
			Severity:     report.SeverityLow,
			Summary:      fmt.Sprintf("%s %s is behind the current %s - browsers and desktop apps ship security fixes every release; update it", c.Name, c.Version, cur),
			FixedVersion: cur,
			References:   []string{referenceURL[c.Name]},
		})
	}
	return audit.Result{Findings: fs, Warnings: ws}, nil
}

// chromePlatform maps this machine's OS to versionhistory's platform id.
func chromePlatform() string {
	switch runtime.GOOS {
	case "darwin":
		return "mac"
	case "linux":
		return "linux"
	default:
		return "win"
	}
}

// fetchLatest resolves the current upstream version of every app name,
// in parallel, with a 7-day cache.
func (s Source) fetchLatest(ctx context.Context, client *http.Client, names []string) map[string]string {
	if path, err := cachePath(); err == nil {
		if m := cachedLatest(path, names); m != nil {
			return m
		}
	}
	var (
		mu     sync.Mutex
		latest = map[string]string{}
	)
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(8)
	for _, name := range names {
		name := name
		g.Go(func() error {
			v, ok := s.current(ctx, client, name)
			if !ok {
				return nil
			}
			mu.Lock()
			latest[name] = v
			mu.Unlock()
			return nil
		})
	}
	_ = g.Wait()
	if len(latest) > 0 {
		if path, err := cachePath(); err == nil {
			writeCache(path, latest)
		}
	}
	return latest
}

// current asks one app's feed.
func (s Source) current(ctx context.Context, client *http.Client, name string) (string, bool) {
	switch name {
	case "chrome":
		return s.chromeCurrent(ctx, client)
	case "firefox":
		return s.firefoxCurrent(ctx, client)
	case "brave", "obs":
		slugs := map[string]string{"brave": "brave/brave-browser", "obs": "obsproject/obs-studio"}
		tags := osv.RepoTags(ctx, client, slugs[name])
		return latestStable(tags)
	}
	return "", false
}

// chromeCurrent reads the stable channel's newest release for this OS
// from Google's versionhistory API.
func (s Source) chromeCurrent(ctx context.Context, client *http.Client) (string, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf(versionHistoryBase, chromePlatform()), nil)
	if err != nil {
		return "", false
	}
	req.Header.Set("User-Agent", "devsec-audit")
	resp, err := client.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", false
	}
	var doc struct {
		Releases []struct {
			Version string `json:"version"`
		} `json:"releases"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc) != nil || len(doc.Releases) == 0 {
		return "", false
	}
	return doc.Releases[0].Version, doc.Releases[0].Version != ""
}

// firefoxCurrent reads Mozilla product-details' latest release.
func (s Source) firefoxCurrent(ctx context.Context, client *http.Client) (string, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, mozillaVersionsURL, nil)
	if err != nil {
		return "", false
	}
	req.Header.Set("User-Agent", "devsec-audit")
	resp, err := client.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", false
	}
	var doc struct {
		Latest string `json:"LATEST_FIREFOX_VERSION"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc) != nil {
		return "", false
	}
	return doc.Latest, doc.Latest != ""
}

// stableTag matches release tags only: v1.2.3, 1.2.3 - never
// 33.1.0-beta1, never a hash.
var stableTag = regexp.MustCompile(`^v?(\d+(\.\d+)*)$`)

// latestStable picks the highest release tag of a repository. Repos tag
// betas and hashes too (obs ships 33.1.0-beta1): only dotted numeric
// tags are releases, and the highest wins.
func latestStable(tags map[string]string) (string, bool) {
	best := ""
	for name := range tags {
		m := stableTag.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		if best == "" || version.Less(best, m[1]) {
			best = m[1]
		}
	}
	return best, best != ""
}

// --- 7-day cache, same shape as the other feed sources -----------------

type cached struct {
	FetchedAt time.Time         `json:"fetched_at"`
	Latest    map[string]string `json:"latest"`
}

func cachePath() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "devsec-audit", "apps.json"), nil
}

func cachedLatest(path string, names []string) map[string]string {
	st, err := os.Stat(path)
	if err != nil || time.Since(st.ModTime()) > DefaultTTL {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var c cached
	if json.Unmarshal(b, &c) != nil || time.Since(c.FetchedAt) > DefaultTTL {
		return nil
	}
	for _, n := range names {
		if _, ok := c.Latest[n]; !ok {
			return nil // incomplete cache: self-heal with a fresh fetch
		}
	}
	return c.Latest
}

func writeCache(path string, latest map[string]string) {
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	b, err := json.Marshal(cached{FetchedAt: time.Now().UTC(), Latest: latest})
	if err != nil {
		return
	}
	_ = os.WriteFile(path, b, 0o644)
}

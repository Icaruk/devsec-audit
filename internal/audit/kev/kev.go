// Package kev enriches findings with CISA's Known Exploited Vulnerabilities
// catalog: the short list of CVEs that are being exploited for real. It adds
// no findings of its own; it only flips a flag on the ones already there.
// Every failure is swallowed: no catalog, no flag, never a failed scan.
package kev

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/devsec-audit/devsec-audit/internal/report"
)

// URL is the CISA catalog, a single JSON document refreshed in place.
const URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

// DefaultTTL is how long the cached catalog file is trusted. CISA updates
// weekly-ish; a day keeps a rescan from re-downloading 3 MB.
const DefaultTTL = 24 * time.Hour

// Entry is the one field the UI surfaces. The catalog's schema is
// camelCase (cveID), unlike OSV's.
type Entry struct {
	CVE string `json:"cveID"`
}

// Index returns the catalog keyed by CVE, nil when it cannot be fetched:
// callers skip enrichment, the scan goes on. The catalog is cached to
// <user cache dir>/devsec-audit/kev.json.
func Index(ctx context.Context, client *http.Client) map[string]Entry {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	path, err := cachePath()
	if err == nil {
		if idx := cached(ctx, client, path); idx != nil {
			return idx
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, URL, nil)
	if err != nil {
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil
	}
	idx, err := Parse(body)
	if err != nil {
		return nil
	}
	if path != "" {
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		_ = os.WriteFile(path, body, 0o644)
	}
	return idx
}

// cached returns the index from the catalog file when it is fresh enough.
func cached(ctx context.Context, client *http.Client, path string) map[string]Entry {
	st, err := os.Stat(path)
	if err != nil || time.Since(st.ModTime()) > DefaultTTL {
		return nil
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	idx, err := Parse(body)
	if err != nil {
		return nil
	}
	return idx
}

func cachePath() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "devsec-audit", "kev.json"), nil
}

// Parse builds the index from a catalog document.
func Parse(b []byte) (map[string]Entry, error) {
	var cat struct {
		Vulnerabilities []Entry `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(b, &cat); err != nil {
		return nil, err
	}
	idx := make(map[string]Entry, len(cat.Vulnerabilities))
	for _, e := range cat.Vulnerabilities {
		if e.CVE != "" {
			idx[e.CVE] = e
		}
	}
	return idx, nil
}

// Enrich flags the findings that appear in the catalog, by id or by any
// alias (GHSAs and CVEs name the same advisory). Returns how many.
func Enrich(fs []report.Finding, idx map[string]Entry) int {
	n := 0
	for i := range fs {
		ids := append([]string{fs[i].ID}, fs[i].Aliases...)
		for _, id := range ids {
			if _, ok := idx[strings.ToUpper(id)]; ok {
				fs[i].KnownExploited = true
				n++
				break
			}
		}
	}
	return n
}

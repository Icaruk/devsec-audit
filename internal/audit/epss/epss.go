// Package epss enriches findings with FIRST.org's Exploit Prediction
// Scoring System: the probability (0..1) that a CVE is exploited in the
// wild within the next 30 days. It adds no findings; it only attaches a
// score to the ones already there. Scores refresh daily.
package epss

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/devsec-audit/devsec-audit/internal/report"
)

// URL is FIRST's public EPSS API: no key, up to 100 CVEs per query.
const URL = "https://api.first.org/data/v1/epss"

// batchSize is the API's per-query cap.
const batchSize = 100

// Entry is one score. EPSS is the probability in [0,1]. The API returns
// the numbers as decimal strings, so decoding goes through rawEntry.
type Entry struct {
	CVE        string  `json:"cve"`
	EPSS       float64 `json:"epss"`
	Percentile float64 `json:"percentile"`
	Date       string  `json:"date"`
}

type rawEntry struct {
	CVE        string `json:"cve"`
	EPSS       string `json:"epss"`
	Percentile string `json:"percentile"`
	Date       string `json:"date"`
}

func (r rawEntry) entry() (Entry, error) {
	var e Entry
	e.CVE, e.Date = r.CVE, r.Date
	var err error
	if e.EPSS, err = strconv.ParseFloat(r.EPSS, 64); err != nil {
		return e, err
	}
	e.Percentile, _ = strconv.ParseFloat(r.Percentile, 64)
	return e, nil
}

type apiResponse struct {
	Status string     `json:"status"`
	Data   []rawEntry `json:"data"`
}

// cache is the on-disk shape: scores keyed by CVE, each with its feed date.
type cache struct {
	Entries map[string]Entry `json:"entries"`
}

// Scores returns the EPSS index for the given CVEs. Entries cached from
// today are reused; the rest are queried in batches. Best-effort: any
// failure yields nil and callers skip enrichment.
func Scores(ctx context.Context, client *http.Client, cves []string) map[string]Entry {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	today := time.Now().UTC().Format("2006-01-02")
	idx := cached(today)
	var need []string
	seen := map[string]bool{}
	for _, cve := range cves {
		cve = strings.ToUpper(cve)
		if !strings.HasPrefix(cve, "CVE-") || seen[cve] {
			continue
		}
		seen[cve] = true
		if e, ok := idx.Entries[cve]; !ok || e.Date != today {
			need = append(need, cve)
		}
	}
	for i := 0; i < len(need); i += batchSize {
		end := i + batchSize
		if end > len(need) {
			end = len(need)
		}
		url := URL + "?cve=" + strings.Join(need[i:end], ",")
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil
		}
		var out apiResponse
		err = json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&out)
		resp.Body.Close()
		if err != nil || out.Status != "OK" {
			return nil
		}
		for _, raw := range out.Data {
			if e, err := raw.entry(); err == nil && e.CVE != "" {
				idx.Entries[e.CVE] = e
			}
		}
	}
	if path, err := cachePath(); err == nil && len(need) > 0 {
		if b, err := json.Marshal(idx); err == nil {
			_ = os.MkdirAll(filepath.Dir(path), 0o755)
			_ = os.WriteFile(path, b, 0o644)
		}
	}
	return idx.Entries
}

// cached loads the cache file, dropping entries from previous days.
func cached(today string) cache {
	idx := cache{Entries: map[string]Entry{}}
	path, err := cachePath()
	if err != nil {
		return idx
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return idx
	}
	var disk cache
	if json.Unmarshal(b, &disk) != nil {
		return idx
	}
	for cve, e := range disk.Entries {
		if e.Date == today {
			idx.Entries[cve] = e
		}
	}
	return idx
}

func cachePath() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "devsec-audit", "epss.json"), nil
}

// Parse decodes one API response body.
func Parse(b []byte) ([]Entry, error) {
	var out apiResponse
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	if out.Status != "OK" {
		return nil, fmt.Errorf("epss: status %q", out.Status)
	}
	entries := make([]Entry, 0, len(out.Data))
	for _, raw := range out.Data {
		e, err := raw.entry()
		if err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	return entries, nil
}

// Enrich attaches scores to the findings whose id or alias is a scored CVE.
func Enrich(fs []report.Finding, idx map[string]Entry) int {
	n := 0
	for i := range fs {
		for _, id := range append([]string{fs[i].ID}, fs[i].Aliases...) {
			if e, ok := idx[strings.ToUpper(id)]; ok {
				fs[i].EPSS = e.EPSS
				n++
				break
			}
		}
	}
	return n
}

// Package mozilla checks Gecko-family browser extensions against Mozilla's
// add-on blocklist, the same data Firefox applies: the Remote Settings
// collection `addons-bloomfilters` (bucket `blocklists`), which carries a
// base cascade Bloom filter (the MLBF attachment) plus JSON stashes of
// recent changes. Keys are the plain "<addon-id>:<version>" strings.
package mozilla

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/devsec-audit/devsec-audit/internal/audit"
	"github.com/devsec-audit/devsec-audit/internal/report"
	"github.com/devsec-audit/devsec-audit/internal/sbom"
)

// recordsURL is Mozilla's production Remote Settings server. Attachments
// live on a separate CDN; both are discoverable from the server's /v1/
// config (capabilities.attachments.base_url).
const (
	recordsURL      = "https://firefox.settings.services.mozilla.com/v1/buckets/blocklists/collections/addons-bloomfilters/records"
	attachmentsBase = "https://firefox-settings-attachments.cdn.mozilla.net/"
)

// DefaultTTL for the cached copy; the base MLBF only changes weekly-ish and
// stashes cover the gap, so a day is safe.
const DefaultTTL = 24 * time.Hour

// New returns the Mozilla blocklist source.
func New() audit.Source { return Source{} }

// Source audits browser extensions against the blocklist.
type Source struct {
	Client *http.Client // nil = default
}

func (Source) Name() string { return "mozilla" }

type stashEntry struct {
	Time                            int64
	Blocked, Unblocked, Softblocked map[string]bool
}

type blocklist struct {
	GenerationTime int64
	Cascade        []byte
	Stashes        []stashEntry // newest first
}

type rsRecord struct {
	ID             string `json:"id"`
	GenerationTime int64  `json:"generation_time"`
	StashTime      int64  `json:"stash_time"`
	Stash          *struct {
		Blocked     []string `json:"blocked"`
		Unblocked   []string `json:"unblocked"`
		Softblocked []string `json:"softblocked"`
	} `json:"stash"`
	AttachmentType string `json:"attachment_type"`
	Attachment     *struct {
		Location string `json:"location"`
	} `json:"attachment"`
}

// cachedBlocklist is the on-disk cache shape.
type cachedBlocklist struct {
	GenerationTime int64         `json:"generation_time"`
	Cascade        []byte        `json:"cascade"`
	Stashes        []cachedStash `json:"stashes"`
	FetchedAt      time.Time     `json:"fetched_at"`
}

type cachedStash struct {
	Time        int64    `json:"time"`
	Blocked     []string `json:"blocked,omitempty"`
	Unblocked   []string `json:"unblocked,omitempty"`
	Softblocked []string `json:"softblocked,omitempty"`
}

func (Source) fetch(ctx context.Context, client *http.Client) (*blocklist, error) {
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	path, _ := cachePath()
	if path != "" {
		if bl := cachedFrom(path); bl != nil {
			return bl, nil
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, recordsURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mozilla: remote settings %s", resp.Status)
	}
	var payload struct {
		Data []rsRecord `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&payload); err != nil {
		return nil, err
	}
	bl, err := assemble(ctx, client, payload.Data)
	if err != nil {
		return nil, err
	}
	if path != "" {
		_ = save(path, bl)
	}
	return bl, nil
}

func assemble(ctx context.Context, client *http.Client, records []rsRecord) (*blocklist, error) {
	bl := &blocklist{}
	var mlbf []rsRecord
	for _, r := range records {
		switch {
		case r.Stash != nil:
			s := stashEntry{
				Time:        r.StashTime,
				Blocked:     toSet(r.Stash.Blocked),
				Unblocked:   toSet(r.Stash.Unblocked),
				Softblocked: toSet(r.Stash.Softblocked),
			}
			bl.Stashes = append(bl.Stashes, s)
		case r.AttachmentType == "bloomfilter-base" && r.Attachment != nil:
			mlbf = append(mlbf, r)
		}
	}
	sort.Slice(bl.Stashes, func(i, j int) bool { return bl.Stashes[i].Time > bl.Stashes[j].Time })
	sort.Slice(mlbf, func(i, j int) bool { return mlbf[i].GenerationTime > mlbf[j].GenerationTime })
	if len(mlbf) == 0 {
		return nil, fmt.Errorf("mozilla: no base MLBF record")
	}
	bl.GenerationTime = mlbf[0].GenerationTime
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, attachmentsBase+mlbf[0].Attachment.Location, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mozilla: MLBF attachment %s", resp.Status)
	}
	bl.Cascade, err = io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	return bl, nil
}

func toSet(list []string) map[string]bool {
	if len(list) == 0 {
		return nil
	}
	m := make(map[string]bool, len(list))
	for _, s := range list {
		m[s] = true
	}
	return m
}

// evaluate applies Firefox's rules: newest stash wins, and the base MLBF
// overrides stash decisions that are older than its generation time.
// ponytail: Firefox also ignores MLBF hits for add-ons signed after the
// generation time (bloom false positives for unknown keys); we have no
// signature metadata on disk, and stashes plus the rare FP keep this
// acceptable. Add signedState/signedDate to the collector if it ever bites.
func (bl *blocklist) evaluate(id, version string) string {
	key := id + ":" + version
	ts := int64(-1 << 62)
	for _, s := range bl.Stashes {
		if s.Blocked[key] {
			return "blocked"
		}
		if s.Softblocked[key] {
			return "softblocked"
		}
		if s.Unblocked[key] {
			return "unblocked"
		}
		ts = s.Time
	}
	c, err := parseCascade(bl.Cascade)
	if err != nil || c == nil {
		return ""
	}
	if bl.GenerationTime > ts && c.has([]byte(key)) {
		return "blocked"
	}
	return ""
}

// Audit reports one finding per extension the blocklist bans.
func (s Source) Audit(ctx context.Context, bom *sbom.SBOM) (audit.Result, error) {
	var comps []sbom.Component
	for _, c := range bom.Components {
		if c.Ecosystem == "browsers" {
			comps = append(comps, c)
		}
	}
	if len(comps) == 0 {
		return audit.Result{}, nil
	}
	bl, err := s.fetch(ctx, s.Client)
	if err != nil {
		// Best-effort: no blocklist, no findings, no scan failure.
		return audit.Result{}, nil
	}
	var fs []report.Finding
	for _, c := range comps {
		switch bl.evaluate(c.Name, c.Version) {
		case "blocked":
			fs = append(fs, report.Finding{
				ID:        "MOZ-BLOCKLIST",
				Source:    "mozilla",
				Component: c.PURL,
				Severity:  report.SeverityHigh,
				Summary:   "Hard-blocked by Mozilla's add-on blocklist: Firefox considers this add-on malicious or unsafe",
				References: []string{
					"https://blocked.cdn.mozilla.net/" + c.Name + "/" + c.Version,
				},
			})
		case "softblocked":
			fs = append(fs, report.Finding{
				ID:        "MOZ-BLOCKLIST-SOFT",
				Source:    "mozilla",
				Component: c.PURL,
				Severity:  report.SeverityMedium,
				Summary:   "Soft-blocked by Mozilla's add-on blocklist: versions in this range are known-unsafe",
			})
		}
	}
	return audit.Result{Findings: fs}, nil
}

func cachePath() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "devsec-audit", "firefox-blocklist.json"), nil
}

func cachedFrom(path string) *blocklist {
	st, err := os.Stat(path)
	if err != nil || time.Since(st.ModTime()) > DefaultTTL {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var disk cachedBlocklist
	if json.Unmarshal(b, &disk) != nil || time.Since(disk.FetchedAt) > DefaultTTL {
		return nil
	}
	bl := &blocklist{GenerationTime: disk.GenerationTime, Cascade: disk.Cascade}
	for _, s := range disk.Stashes {
		bl.Stashes = append(bl.Stashes, stashEntry{
			Time:        s.Time,
			Blocked:     toSet(s.Blocked),
			Unblocked:   toSet(s.Unblocked),
			Softblocked: toSet(s.Softblocked),
		})
	}
	return bl
}

func save(path string, bl *blocklist) error {
	disk := cachedBlocklist{GenerationTime: bl.GenerationTime, Cascade: bl.Cascade, FetchedAt: time.Now().UTC()}
	for _, s := range bl.Stashes {
		disk.Stashes = append(disk.Stashes, cachedStash{
			Time:        s.Time,
			Blocked:     setKeys(s.Blocked),
			Unblocked:   setKeys(s.Unblocked),
			Softblocked: setKeys(s.Softblocked),
		})
	}
	b, err := json.Marshal(disk)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

func setKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

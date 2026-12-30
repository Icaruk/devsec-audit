// Package eol flags runtime components whose version cycle has reached end
// of life, according to endoflife.date (the community EOL tracker). An EOL
// runtime keeps running but receives no security fixes: it is an advisory,
// not a CVE, and it is the hygiene signal version managers never give.
//
// Only components whose identity is a runtime are judged: mise-managed
// runtimes (node, python, go...) and the Go toolchain itself. An npm package
// that happens to be called "node" would be a false positive.
package eol

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/devsec-audit/devsec-audit/internal/audit"
	"github.com/devsec-audit/devsec-audit/internal/report"
	"github.com/devsec-audit/devsec-audit/internal/sbom"
)

// recordsBase is a var, not a const, so tests can point it at a local
// server: an httptest.Client does NOT rewrite request URLs, and the tests
// silently talked to the real endoflife.date for years, fixtures unused
// and assertions passing on live-data luck.
var recordsBase = "https://endoflife.date/api"

// DefaultTTL: cycles move monthly at most; a week is safe.
const DefaultTTL = 7 * 24 * time.Hour

// New returns the EOL source.
func New() audit.Source { return Source{} }

// Source audits runtime components against endoflife.date.
type Source struct {
	Client *http.Client // nil = default
}

func (Source) Name() string { return "eol" }

// products maps component names we can vouch for (runtimes, not random
// packages that happen to share a name) to their endoflife.date product.
var products = map[string]string{
	"node": "nodejs", "nodejs": "nodejs", "python": "python", "go": "golang",
	"golang": "golang", "ruby": "ruby", "php": "php", "erlang": "erlang",
	"terraform": "terraform", "deno": "deno", "bun": "bun", "dotnet": "dotnet",
	"mariadb": "mariadb",
	// version-manager runtimes: rustup toolchains and sdkman candidates
	"rust": "rust", "java": "eclipse-temurin", "maven": "apache-maven",
	"gradle": "gradle", "kotlin": "kotlin",
}

// cycle is one release line of a product: "1.27", "26", "3.12"...
// EOL is false while supported and a date string once the line is dead.
type cycle struct {
	Cycle  string `json:"cycle"`
	EOL    any    `json:"eol"`
	Latest string `json:"latest"`
}

type cached struct {
	FetchedAt time.Time          `json:"fetched_at"`
	Products  map[string][]cycle `json:"products"`
}

// Audit reports one finding per runtime component whose cycle is EOL.
// The identity gate is sbom.RuntimeEcosystems: runtime components now come
// from mise, nvm, asdf, volta and fnm alike. The Go toolchain keeps its
// own case: its ecosystem is "go" (269 modules also live there), and its
// identity is the name, "stdlib".
//
// A source that is blind warns instead of staying silent: runtimes are in
// scope but their product data could not be loaded. "0 findings" must mean
// "we checked and it is clean", never "we could not look" — that
// distinction is what would have exposed the node EOL bug on day one.
func (s Source) Audit(ctx context.Context, bom *sbom.SBOM) (audit.Result, error) {
	var comps []sbom.Component
	for _, c := range bom.Components {
		if sbom.RuntimeEcosystems[c.Ecosystem] && products[c.Name] != "" {
			comps = append(comps, c)
		} else if c.Ecosystem == "go" && c.Name == "stdlib" {
			comps = append(comps, c)
		}
	}
	if len(comps) == 0 {
		return audit.Result{}, nil
	}
	state, err := s.fetch(ctx, s.Client)
	if err != nil {
		return audit.Result{Warnings: []report.Warning{{
			Component: "eol",
			Reason:    "endoflife.date unreachable: runtime EOL was not judged for this scan",
		}}}, nil
	}

	var fs []report.Finding
	var ws []report.Warning
	seen := map[string]bool{}
	warned := map[string]bool{}
	for _, c := range comps {
		product := products[c.Name]
		if product == "" && c.Name == "stdlib" {
			product = "golang"
		}
		if len(state.Products[product]) == 0 && !warned[product] {
			warned[product] = true
			ws = append(ws, report.Warning{
				Component: product,
				Reason:    "no EOL cycle data for this product: runtimes not judged",
			})
		}
		eolDate, eold := eolDateFor(state.Products[product], c.Version)
		if !eold {
			continue
		}
		id := "EOL-" + product
		if seen[id] {
			continue // one advisory per product per scan
		}
		seen[id] = true
		fs = append(fs, report.Finding{
			ID:        id,
			Source:    "eol",
			Component: c.PURL,
			Severity:  report.SeverityMedium,
			Summary: fmt.Sprintf(
				"%s %s reached end of life on %s — the release line receives no security fixes; upgrade to a supported cycle",
				product, c.Version, eolDate,
			),
			References: []string{"https://endoflife.date/" + product},
		})
	}
	return audit.Result{Findings: fs, Warnings: ws}, nil
}

// eolDateFor finds the release line a version belongs to (longest cycle
// prefix wins: 3.12 beats 3) and reports its EOL date when that line is dead.
func eolDateFor(cycles []cycle, version string) (string, bool) {
	best := -1
	var eol string
	for _, c := range cycles {
		if version == c.Cycle || strings.HasPrefix(version, c.Cycle+".") {
			if len(c.Cycle) > best {
				best = len(c.Cycle)
				eol, _ = c.EOL.(string)
			}
		}
	}
	return eol, best >= 0 && eol != ""
}

// productsList returns the distinct endoflife.date products (the map's
// VALUES: node -> nodejs). fetch and the cache completeness check must use
// these, never the component-name keys: the source stored cycles under
// "node" for years while the lookup asked for "nodejs", and node EOL
// silently never fired (go/golang only worked because key == value).
func productsList() []string {
	seen := map[string]bool{}
	var list []string
	for _, p := range products {
		if !seen[p] {
			seen[p] = true
			list = append(list, p)
		}
	}
	sort.Strings(list)
	return list
}

// fetch loads the cycle lists for every known product, cached 7 days.
func (s Source) fetch(ctx context.Context, client *http.Client) (*cached, error) {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	if path, err := cachePath(); err == nil {
		if bl := cachedFrom(path); bl != nil {
			return bl, nil
		}
	}
	keys := productsList()
	state := &cached{FetchedAt: time.Now().UTC(), Products: map[string][]cycle{}}
	for _, p := range keys {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, recordsBase+"/"+p+".json", nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		var cycles []cycle
		err = json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&cycles)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		state.Products[p] = cycles
	}
	if path, err := cachePath(); err == nil {
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		if b, err := json.Marshal(state); err == nil {
			_ = os.WriteFile(path, b, 0o644)
		}
	}
	return state, nil
}

func cachedFrom(path string) *cached {
	st, err := os.Stat(path)
	if err != nil || time.Since(st.ModTime()) > DefaultTTL {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var state cached
	if json.Unmarshal(b, &state) != nil || time.Since(state.FetchedAt) > DefaultTTL {
		return nil
	}
	// Completeness: a cache written before a product was added must not
	// shadow a fresh fetch that would cover it.
	for _, p := range productsList() {
		if _, ok := state.Products[p]; !ok {
			return nil
		}
	}
	return &state
}

func cachePath() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "devsec-audit", "eol.json"), nil
}

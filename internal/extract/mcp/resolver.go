// Registry resolution for unpinned MCP servers. `npx -y pkg` fetches
// latest at execution time, so resolving latest at scan time is what will
// actually run: the server becomes a real, auditable package. A registry
// that cannot be asked leaves the honest un-audited entry (fail open, the
// osv warning keeps saying so).
package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/devsec-audit/devsec-audit/internal/extract"
	"golang.org/x/sync/errgroup"
)

// Registry bases are vars so tests can point them at a fake server (an
// httptest.Client does NOT rewrite request URLs).
var (
	npmLatestBase  = "https://registry.npmjs.org/"
	pypiJSONBase   = "https://pypi.org/pypi/"
	resolveTimeout = 10 * time.Second
)

// pending is one unpinned package declaration awaiting its registry
// lookup: idx is the slot in the collector's output to replace.
type pending struct {
	idx    int
	eco    string // npm | pypi
	name   string // registry package name
	source string // provenance without the "(unpinned ...)" suffix
}

// resolveLatest returns the latest published version of a package from
// its registry. Anything that is not a clean 200+version yields false:
// the caller keeps the un-audited entry.
func resolveLatest(ctx context.Context, client *http.Client, eco, name string) (string, bool) {
	cctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	var endpoint string
	switch eco {
	case "npm":
		endpoint = npmLatestBase + url.PathEscape(name) + "/latest"
	case "pypi":
		endpoint = pypiJSONBase + url.PathEscape(name) + "/json"
	default:
		return "", false
	}
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, endpoint, nil)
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
	var doc struct {
		Version string `json:"version"` // npm /latest
		Info    struct {
			Version string `json:"version"` // pypi /json
		} `json:"info"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc) != nil {
		return "", false
	}
	if doc.Info.Version != "" {
		return doc.Info.Version, true
	}
	return doc.Version, doc.Version != ""
}

// resolveAll turns every resolvable pending into its real package, a few
// at a time. Failures keep the un-audited entry: configured and visible,
// honestly not audited.
func resolveAll(ctx context.Context, pkgs []extract.Package, pend []pending) []extract.Package {
	if len(pend) == 0 {
		return pkgs
	}
	client := &http.Client{Timeout: resolveTimeout}
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(4)
	var mu sync.Mutex
	for _, pd := range pend {
		pd := pd
		g.Go(func() error {
			v, ok := resolveLatest(ctx, client, pd.eco, pd.name)
			if !ok {
				return nil
			}
			mu.Lock()
			pkgs[pd.idx] = extract.Package{
				Name:      pd.name,
				Version:   v,
				Ecosystem: pd.eco,
				Source:    fmt.Sprintf("%s (version resolved from the %s registry at collect time)", pd.source, pd.eco),
			}
			mu.Unlock()
			return nil
		})
	}
	_ = g.Wait()
	return pkgs
}

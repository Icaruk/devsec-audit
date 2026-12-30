package eol

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devsec-audit/devsec-audit/internal/sbom"
)

// testdata/golang.json: the real endoflife.date response for the golang
// product. Cycle 1.27 is supported; older cycles carry an EOL date.
func realCycles(t *testing.T) []cycle {
	t.Helper()
	b, err := os.ReadFile("testdata/golang.json")
	if err != nil {
		t.Fatal(err)
	}
	var cycles []cycle
	if json.Unmarshal(b, &cycles) != nil {
		t.Fatal("fixture is not valid JSON")
	}
	return cycles
}

func TestEolDateFor(t *testing.T) {
	cycles := realCycles(t)
	if date, ok := eolDateFor(cycles, "1.27.4"); ok || date != "" {
		t.Errorf("1.27.4 is a supported cycle, got eol=%q ok=%v", date, ok)
	}
	if date, ok := eolDateFor(cycles, "1.21.0"); !ok || date == "" {
		t.Errorf("1.21.0 must map to a dead cycle, got eol=%q ok=%v", date, ok)
	}
	if _, ok := eolDateFor(cycles, "9.9.9"); ok {
		t.Error("unknown version must not match any cycle")
	}
}

// Only runtime components are judged (mise runtimes and the Go toolchain);
// an EOL cycle produces exactly one finding per product.
func TestAuditFlagsEolRuntimes(t *testing.T) {
	// The cache must not leak into (or read from) the machine's real one:
	// fetch writes what the test server serves.
	t.Setenv("HOME", t.TempDir())        // unix
	t.Setenv("USERPROFILE", t.TempDir()) // windows: os.UserHomeDir reads USERPROFILE
	t.Setenv("LOCALAPPDATA", t.TempDir()) // windows: os.UserCacheDir reads %LocalAppData% - the REAL cache must not shadow the fixture
	cyclesJSON, err := os.ReadFile("testdata/golang.json")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(cyclesJSON) // served for every product: fixture is golang's
	}))
	t.Cleanup(srv.Close)
	oldBase := recordsBase
	recordsBase = srv.URL + "/api" // without this the test hits the real site
	t.Cleanup(func() { recordsBase = oldBase })

	bom := &sbom.SBOM{Components: []sbom.Component{
		{Name: "stdlib", Version: "1.21.0", Ecosystem: "go", PURL: "pkg:golang/stdlib@1.21.0"},
		{Name: "minimist", Version: "0.2.1", Ecosystem: "npm", PURL: "pkg:npm/minimist@0.2.1"},
		{Name: "goreleaser", Version: "2.0.0", Ecosystem: "mise", PURL: "pkg:generic/goreleaser@2.0.0"},
	}}
	res, err := Source{Client: srv.Client()}.Audit(t.Context(), bom)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].ID != "EOL-golang" ||
		res.Findings[0].Component != "pkg:golang/stdlib@1.21.0" {
		t.Fatalf("got %+v, want one EOL-golang finding on the stdlib", res.Findings)
	}
}

// A blind source warns: runtimes in scope, feed unreachable. This is the
// guard that would have exposed the day-one EOL bug as a warning instead
// of years of silent "0 findings".
func TestAuditWarnsWhenFeedUnreachable(t *testing.T) {
	t.Setenv("HOME", t.TempDir())        // unix
	t.Setenv("USERPROFILE", t.TempDir()) // windows: os.UserHomeDir reads USERPROFILE
	t.Setenv("LOCALAPPDATA", t.TempDir()) // windows: os.UserCacheDir reads %LocalAppData% - the REAL cache must not shadow the fixture
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	oldBase := recordsBase
	recordsBase = srv.URL + "/api" // without this the test hits the real site
	t.Cleanup(func() { recordsBase = oldBase })

	bom := &sbom.SBOM{Components: []sbom.Component{
		{Name: "node", Version: "20.19.5", Ecosystem: "nvm", PURL: "pkg:generic/node@20.19.5"},
	}}
	res, err := Source{Client: srv.Client()}.Audit(t.Context(), bom)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("unreachable feed produced findings: %+v", res.Findings)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0].Reason, "unreachable") {
		t.Fatalf("got warnings %+v, want one endoflife.date unreachable warning", res.Warnings)
	}
}

// Regression for the key/value bug: fetch stored cycles under the
// component-name key ("node") while the lookup asked for the product
// ("nodejs"), so node EOL silently never fired (go/golang only worked
// because key == value). testdata/nodejs.json is the real endoflife.date
// feed: cycle 20 died 2026-04-30, 22/24/26 are supported.
func TestAuditFlagsNodeEol(t *testing.T) {
	t.Setenv("HOME", t.TempDir())        // unix
	t.Setenv("USERPROFILE", t.TempDir()) // windows: os.UserHomeDir reads USERPROFILE
	t.Setenv("LOCALAPPDATA", t.TempDir()) // windows: os.UserCacheDir reads %LocalAppData% - the REAL cache must not shadow the fixture
	golangJSON, err := os.ReadFile("testdata/golang.json")
	if err != nil {
		t.Fatal(err)
	}
	nodeJSON, err := os.ReadFile("testdata/nodejs.json")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/nodejs.json":
			_, _ = w.Write(nodeJSON)
		default:
			_, _ = w.Write(golangJSON)
		}
	}))
	t.Cleanup(srv.Close)
	oldBase := recordsBase
	recordsBase = srv.URL + "/api" // without this the test hits the real site
	t.Cleanup(func() { recordsBase = oldBase })

	bom := &sbom.SBOM{Components: []sbom.Component{
		{Name: "node", Version: "20.19.5", Ecosystem: "nvm", PURL: "pkg:generic/node@20.19.5"},
		{Name: "node", Version: "24.22.1", Ecosystem: "nvm", PURL: "pkg:generic/node@24.22.1"},
		{Name: "node", Version: "26.13.0", Ecosystem: "mise", PURL: "pkg:generic/node@26.13.0"},
	}}
	res, err := Source{Client: srv.Client()}.Audit(t.Context(), bom)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].ID != "EOL-nodejs" ||
		res.Findings[0].Component != "pkg:generic/node@20.19.5" {
		t.Fatalf("got %+v, want exactly one EOL-nodejs on node@20.19.5", res.Findings)
	}
}

// Regression for the shadow cache: a cache written before a product was
// added (or by the old key-mismatched code, which stored "node") must be
// rejected instead of shadowing a fresh fetch.
func TestCachedFromRejectsIncomplete(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "eol.json")

	stale := cached{FetchedAt: time.Now().UTC(), Products: map[string][]cycle{"node": {}}}
	b, _ := json.Marshal(stale)
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if cachedFrom(path) != nil {
		t.Error("incomplete cache (node instead of nodejs) must be rejected")
	}

	complete := map[string][]cycle{}
	for _, p := range productsList() {
		complete[p] = nil
	}
	fresh := cached{FetchedAt: time.Now().UTC(), Products: complete}
	b, _ = json.Marshal(fresh)
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if cachedFrom(path) == nil {
		t.Error("complete fresh cache must be accepted")
	}
}

package osv

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/devsec-audit/devsec-audit/internal/sbom"
)

// fake returns a server that answers every query with testdata/query.json
// and counts the requests it receives.
func fake(t *testing.T) (*httptest.Server, *int64) {
	t.Helper()
	body, err := os.ReadFile("testdata/query.json")
	if err != nil {
		t.Fatal(err)
	}
	var n int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&n, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

// Generic purls outside vscode (winget, scoop, mise, browsers) have no OSV
// answer and cost no request; vscode extensions are queried by Marketplace
// id under the VSCode ecosystem; everything else by purl.
func TestAuditSkipsGenericPurls(t *testing.T) {
	queryBody, err := os.ReadFile("testdata/query.json")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var n int64
	var vscodeQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		atomic.AddInt64(&n, 1)
		mu.Lock()
		if strings.Contains(string(raw), `"ecosystem":"VSCode"`) {
			vscodeQuery = string(raw)
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(queryBody)
	}))
	t.Cleanup(srv.Close)

	bom := &sbom.SBOM{Components: []sbom.Component{
		{Name: "evilcorp.stealer", Version: "1.0.0", Ecosystem: "vscode", PURL: "pkg:generic/evilcorp.stealer@1.0.0"},
		{Name: "7zip.7zip", Version: "26.06", PURL: "pkg:generic/7zip.7zip@26.06"},
		{Name: "minimist", Version: "0.2.1", PURL: "pkg:npm/minimist@0.2.1"},
	}}

	res, err := Source{Endpoint: srv.URL + "/v1/query"}.Audit(context.Background(), bom)
	if err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt64(&n); got != 2 {
		t.Errorf("got %d requests to OSV, want 2 (bare generic skipped, vscode queried)", got)
	}
	if len(res.Findings) != 2 {
		t.Errorf("got %d findings, want 2", len(res.Findings))
	}
	// The vscode query identifies the extension by Marketplace id + version,
	// never by purl: OSV has no purl type for it.
	if vscodeQuery == "" || strings.Contains(vscodeQuery, `"purl"`) ||
		!strings.Contains(vscodeQuery, `"name":"evilcorp.stealer"`) || !strings.Contains(vscodeQuery, `"version":"1.0.0"`) {
		t.Errorf("vscode query by Marketplace id expected, got %s", vscodeQuery)
	}
}

// Unverifiable repo identities become warnings, not findings: a private or
// gone repository means the GIT-range check could not run, and no repo
// declared means there was nothing to check against.
func TestAuditRepoWarnings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "info/refs") {
			// github.com answering 404 = private, gone or renamed.
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"vulns":[]}`))
	}))
	t.Cleanup(srv.Close)
	// github.com answers 404 for every repo: private or gone.
	orig := githubHostForTest
	githubHostForTest = srv.URL
	t.Cleanup(func() { githubHostForTest = orig })

	bom := &sbom.SBOM{Components: []sbom.Component{
		{Name: "a.b", Version: "1", Ecosystem: "vscode", PURL: "pkg:generic/a.b@1"},
		{Name: "c.d", Version: "1", Ecosystem: "vscode", Repo: "https://gitlab.com/owner/repo", PURL: "pkg:generic/c.d@1"},
		{Name: "e.f", Version: "1", Ecosystem: "vscode", Repo: "https://github.com/owner/gone", PURL: "pkg:generic/e.f@1"},
		{Name: "g.h", Version: "1", Ecosystem: "vscode", Repo: "https://github.com/owner/here", PURL: "pkg:generic/g.h@1"},
	}}
	res, err := Source{Endpoint: srv.URL + "/v1/query"}.Audit(context.Background(), bom)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("got %+v findings, want none", res.Findings)
	}
	if len(res.Warnings) != 4 {
		t.Fatalf("got %d warnings, want 4: %+v", len(res.Warnings), res.Warnings)
	}
	want := map[string]string{
		"pkg:generic/a.b@1": "no source repository",
		"pkg:generic/c.d@1": "not on GitHub",
		"pkg:generic/e.f@1": "private or gone",
		"pkg:generic/g.h@1": "private or gone",
	}
	for _, w := range res.Warnings {
		if !strings.Contains(w.Reason, want[w.Component]) {
			t.Errorf("%s: reason %q does not mention %q", w.Component, w.Reason, want[w.Component])
		}
	}
}

// Repo identity end to end: an extension whose manifest declares a GitHub
// repo is queried by the commit of its version's tag; the finding survives
// only when the advisory's GIT range is filed against that same repo.
func TestAuditRepoIdentity(t *testing.T) {
	mux := http.NewServeMux()
	// Log unmatched paths: any 404 here explains a missing step.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		t.Logf("UNMATCHED %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	})
	mux.HandleFunc("/v1/query", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(raw), `"commit"`) {
			// A GIT-range advisory: no package, only commit ranges.
			_, _ = w.Write([]byte(`{"vulns":[{"id":"CVE-2026-11422","database_specific":{"severity":"HIGH"},"references":[{"url":"https://x"}]}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"vulns":[]}`))
	})
	// Entry fetches: the advisory is filed against the queried repo.
	mux.HandleFunc("/v1/vulns/CVE-2026-11422", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"id":"CVE-2026-11422","affected":[{"ranges":[{"type":"GIT","repo":"https://github.com/owner/ext","events":[{"introduced":"aaaa"}]}]}]}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	// The extension's own repo: tag v1.0.0 at the commit the advisory covers.
	refs := pkt("# service=git-upload-pack") + "0000" +
		pkt("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa refs/heads/main") + "0000" +
		pkt("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa refs/tags/v1.0.0") + "0000"
	refsHandler := func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(refs))
	}
	mux.HandleFunc("/owner/ext.git/info/refs", refsHandler)
	// Route github.com through the same fake server: fetchRepoTags only
	// talks to github.com, so the test swaps the host instead.
	orig := githubHostForTest
	githubHostForTest = srv.URL
	t.Cleanup(func() { githubHostForTest = orig })

	bom := &sbom.SBOM{Components: []sbom.Component{
		{Name: "owner.ext", Version: "1.0.0", Ecosystem: "vscode", Repo: "https://github.com/owner/ext", PURL: "pkg:generic/owner.ext@1.0.0"},
	}}
	res, err := Source{Endpoint: srv.URL + "/v1/query"}.Audit(context.Background(), bom)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].ID != "CVE-2026-11422" || res.Findings[0].Component != "pkg:generic/owner.ext@1.0.0" {
		t.Errorf("repo-identity finding expected, got %+v", res.Findings)
	}

	// Same advisory filed against another repo: dropped, not kept.
	mux2 := http.NewServeMux()
	mux2.HandleFunc("/owner/ext.git/info/refs", refsHandler)
	mux2.HandleFunc("/v1/query", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(raw), `"commit"`) {
			_, _ = w.Write([]byte(`{"vulns":[{"id":"CVE-2026-11422","database_specific":{"severity":"HIGH"}}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"vulns":[]}`))
	})
	mux2.HandleFunc("/v1/vulns/CVE-2026-11422", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"id":"CVE-2026-11422","affected":[{"ranges":[{"type":"GIT","repo":"https://github.com/other/repo","events":[{"introduced":"aaaa"}]}]}]}`))
	})
	srv2 := httptest.NewServer(mux2)
	t.Cleanup(srv2.Close)
	githubHostForTest = srv2.URL
	res, err = Source{Endpoint: srv2.URL + "/v1/query", Cache: nil}.Audit(context.Background(), bom)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("advisory of another repo must be dropped, got %+v", res.Findings)
	}
}

// A failing query for one component must not fail the scan, and rejects from
// a non-200 status are swallowed the same way.
func TestAuditToleratesFailures(t *testing.T) {
	var n int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&n, 1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	bom := &sbom.SBOM{Components: []sbom.Component{
		{Name: "a", Version: "1", PURL: "pkg:npm/a@1"},
		{Name: "b", Version: "1", PURL: "pkg:npm/b@1"},
	}}
	res, err := Source{Endpoint: srv.URL, Concurrency: 2}.Audit(context.Background(), bom)
	if err != nil {
		t.Fatalf("audit must be best-effort, got %v", err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("got %+v, want no findings", res.Findings)
	}
	if got := atomic.LoadInt64(&n); got != 2 {
		t.Errorf("got %d requests, want 2", got)
	}
}

package homebrew

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/devsec-audit/devsec-audit/internal/report"
	"github.com/devsec-audit/devsec-audit/internal/sbom"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// server serves the real captured API responses: jq's formula (current
// 1.8.2) and ngrok's cask (junk-version shape). Everything else 404s —
// including doppler, which the real API genuinely does not know.
func server(t *testing.T) {
	t.Helper()
	jq := fixture(t, "formula-jq.json")
	ngrok := fixture(t, "cask-ngrok.json")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/formula/jq.json":
			_, _ = w.Write(jq)
		case "/api/cask/ngrok.json":
			_, _ = w.Write(ngrok)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	oldBase := defaultAPIBase
	defaultAPIBase = srv.URL + "/api" // without this the test hits the real API
	t.Cleanup(func() { defaultAPIBase = oldBase })
}

// End-to-end per the silent-failure contract: SBOM in, findings and
// warnings out, feeds from captured testdata.
func TestAuditCurrency(t *testing.T) {
	t.Setenv("HOME", t.TempDir()) // cache isolation
	t.Setenv("XDG_CACHE_HOME", t.TempDir()) // unix
	t.Setenv("LOCALAPPDATA", t.TempDir()) // windows: os.UserCacheDir reads %LocalAppData%
	server(t)

	bom := &sbom.SBOM{Components: []sbom.Component{
		{Name: "jq", Version: "1.6", Ecosystem: "homebrew", PURL: "pkg:generic/jq@1.6", Sources: []string{"brew formula"}},
		{Name: "jq", Version: "1.8.2", Ecosystem: "homebrew", PURL: "pkg:generic/jq@1.8.2", Sources: []string{"brew formula"}},
		{Name: "ngrok", Version: "3.2.0", Ecosystem: "homebrew", PURL: "pkg:generic/ngrok@3.2.0", Sources: []string{"brew cask"}},
		{Name: "doppler", Version: "3.76.5", Ecosystem: "homebrew", PURL: "pkg:generic/doppler@3.76.5", Sources: []string{"brew cask"}},
	}}
	res, err := New().Audit(t.Context(), bom)
	if err != nil {
		t.Fatal(err)
	}

	if len(res.Findings) != 2 {
		t.Fatalf("findings = %+v, want jq@1.6 and ngrok@3.2.0 outdated", res.Findings)
	}
	if f := find(res.Findings, "BREW-OUTDATED-jq"); f == nil || f.FixedVersion != "1.8.2" {
		t.Errorf("jq finding wrong: %+v", f)
	}
	// The cask's current version carries junk ("3.39.16,6jfPuXZimW,a"):
	// the fix target must be the cleaned 3.39.16.
	if f := find(res.Findings, "BREW-OUTDATED-ngrok"); f == nil || f.FixedVersion != "3.39.16" {
		t.Errorf("ngrok finding wrong (junk version not cleaned?): %+v", f)
	}
	// doppler: real 404 upstream, honest warning, no invented version.
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0].Reason, "not found in the Homebrew API") {
		t.Fatalf("warnings = %+v, want one not-found warning for doppler", res.Warnings)
	}
}

// A blind source warns once: the API unreachable beats "not found" for
// every package.
func TestAuditBlind(t *testing.T) {
	t.Setenv("HOME", t.TempDir())        // unix
	t.Setenv("USERPROFILE", t.TempDir()) // windows: os.UserHomeDir reads USERPROFILE
	t.Setenv("XDG_CACHE_HOME", t.TempDir()) // unix
	t.Setenv("LOCALAPPDATA", t.TempDir()) // windows: os.UserCacheDir reads %LocalAppData%
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	oldBase := defaultAPIBase
	defaultAPIBase = srv.URL + "/api"
	t.Cleanup(func() { defaultAPIBase = oldBase })

	bom := &sbom.SBOM{Components: []sbom.Component{
		{Name: "jq", Version: "1.6", Ecosystem: "homebrew", PURL: "pkg:generic/jq@1.6", Sources: []string{"brew formula"}},
	}}
	res, err := New().Audit(t.Context(), bom)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("blind source produced findings: %+v", res.Findings)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0].Reason, "unreachable") {
		t.Fatalf("warnings = %+v, want one unreachable warning", res.Warnings)
	}
}

func find(fs []report.Finding, id string) *report.Finding {
	for i := range fs {
		if fs[i].ID == id {
			return &fs[i]
		}
	}
	return nil
}

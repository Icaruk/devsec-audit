package jetbrains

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

// testdata/marketplace-ideavim.xml is the REAL response head (the current
// entry with its version) captured from the marketplace's update-check
// endpoint.
func server(t *testing.T) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "marketplace-ideavim.xml"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("pluginId") {
		case "IdeaVIM":
			_, _ = w.Write(b)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	old := defaultMarketplace
	defaultMarketplace = srv.URL + "/plugins/list?pluginId=" // without this the test hits the real marketplace
	t.Cleanup(func() { defaultMarketplace = old })
}

// End-to-end per the silent-failure contract.
func TestAuditCurrency(t *testing.T) {
	t.Setenv("HOME", t.TempDir())        // unix
	t.Setenv("USERPROFILE", t.TempDir()) // windows: os.UserHomeDir reads USERPROFILE
	t.Setenv("XDG_CACHE_HOME", t.TempDir()) // unix
	t.Setenv("LOCALAPPDATA", t.TempDir()) // windows: os.UserCacheDir reads %LocalAppData%
	server(t)

	bom := &sbom.SBOM{Components: []sbom.Component{
		{Name: "IdeaVIM", Version: "2.49.1", Ecosystem: "jetbrains", PURL: "pkg:generic/IdeaVIM@2.49.1", Sources: []string{"jetbrains: IntelliJIdea2024.3"}},
		{Name: "IdeaVIM", Version: "2.50.0", Ecosystem: "jetbrains", PURL: "pkg:generic/IdeaVIM@2.50.0"},
		{Name: "CustomInternal", Version: "1.0", Ecosystem: "jetbrains", PURL: "pkg:generic/CustomInternal@1.0"},
	}}
	res, err := New().Audit(t.Context(), bom)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("findings = %+v, want only IdeaVIM@2.49.1 outdated", res.Findings)
	}
	f := find(res.Findings, "JETBRAINS-OUTDATED-IdeaVIM")
	if f == nil || f.FixedVersion != "2.50.0" {
		t.Errorf("IdeaVIM finding wrong: %+v", f)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0].Reason, "not found in the JetBrains marketplace") {
		t.Fatalf("warnings = %+v, want one not-found warning for the internal plugin", res.Warnings)
	}
}

func TestAuditBlind(t *testing.T) {
	t.Setenv("HOME", t.TempDir())        // unix
	t.Setenv("USERPROFILE", t.TempDir()) // windows: os.UserHomeDir reads USERPROFILE
	t.Setenv("XDG_CACHE_HOME", t.TempDir()) // unix
	t.Setenv("LOCALAPPDATA", t.TempDir()) // windows: os.UserCacheDir reads %LocalAppData%
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	old := defaultMarketplace
	defaultMarketplace = srv.URL + "/plugins/list?pluginId="
	t.Cleanup(func() { defaultMarketplace = old })

	bom := &sbom.SBOM{Components: []sbom.Component{
		{Name: "IdeaVIM", Version: "2.49.1", Ecosystem: "jetbrains", PURL: "pkg:generic/IdeaVIM@2.49.1"},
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

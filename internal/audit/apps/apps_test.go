package apps

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devsec-audit/devsec-audit/internal/report"
	"github.com/devsec-audit/devsec-audit/internal/sbom"
)

// Real tag shapes (verified live): Brave prefixes v, OBS ships betas and
// plain tags. Betas are not releases.
func TestLatestStable(t *testing.T) {
	brave := map[string]string{
		"v1.104.16": "aa", "v1.104.15": "bb", "v1.9.0": "cc",
		"v1.105.0-beta1": "dd", "nightly": "ee",
	}
	if v, ok := latestStable(brave); !ok || v != "1.104.16" {
		t.Errorf("brave = %q %v, want 1.104.16", v, ok)
	}
	obs := map[string]string{
		"33.1.0-beta1": "aa", "33.0.3": "bb", "33.0.2": "cc", "32.1.1": "dd",
	}
	if v, ok := latestStable(obs); !ok || v != "33.0.3" {
		t.Errorf("obs = %q %v, want 33.0.3", v, ok)
	}
	if _, ok := latestStable(map[string]string{"main": "aa", "vNIGHTLY-2024": "bb"}); ok {
		t.Error("a repo without release tags must answer false")
	}
}

// End to end: chrome behind current produces one APP-OUTDATED finding;
// firefox on the current release produces none. Feeds are pointed at a
// local server, cache at a temp dir.
func TestAudit(t *testing.T) {
	isolateCache(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/v1/chrome/"):
			_, _ = w.Write([]byte(`{"releases":[{"version":"159.0.8154.113"}]}`))
		case r.URL.Path == "/firefox_versions.json":
			_, _ = w.Write([]byte(`{"LATEST_FIREFOX_VERSION":"162.0.2"}`))
		default:
			http.Error(w, "boom", http.StatusInternalServerError)
		}
	}))
	t.Cleanup(srv.Close)
	oldVH, oldMZ := versionHistoryBase, mozillaVersionsURL
	versionHistoryBase, mozillaVersionsURL = srv.URL+"/v1/chrome/platforms/%s/channels/stable/versions/all/releases", srv.URL+"/firefox_versions.json"
	t.Cleanup(func() { versionHistoryBase, mozillaVersionsURL = oldVH, oldMZ })

	res, err := Source{Client: srv.Client()}.Audit(context.Background(), &sbom.SBOM{Components: []sbom.Component{
		{Name: "chrome", Version: "130.0.6723.1", Ecosystem: "apps", Namespace: "apps", PURL: "pkg:generic/apps/chrome@130.0.6723.1"},
		{Name: "firefox", Version: "162.0.2", Ecosystem: "apps", Namespace: "apps", PURL: "pkg:generic/apps/firefox@162.0.2"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].ID != "APP-OUTDATED-chrome" {
		t.Fatalf("got %+v, want exactly APP-OUTDATED-chrome", res.Findings)
	}
	f := res.Findings[0]
	if f.Severity != report.SeverityLow || f.FixedVersion != "159.0.8154.113" ||
		f.Component != "pkg:generic/apps/chrome@130.0.6723.1" {
		t.Errorf("finding shape wrong: %+v", f)
	}
	if len(f.References) != 1 || !strings.Contains(f.References[0], "chromereleases") {
		t.Errorf("provenance lost: %+v", f)
	}
}

// Every feed failing warns instead of pretending the apps are current.
func TestAuditFeedsDown(t *testing.T) {
	isolateCache(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	oldVH, oldMZ := versionHistoryBase, mozillaVersionsURL
	versionHistoryBase, mozillaVersionsURL = srv.URL+"/vh", srv.URL+"/ff"
	t.Cleanup(func() { versionHistoryBase, mozillaVersionsURL = oldVH, oldMZ })

	res, err := Source{Client: srv.Client()}.Audit(context.Background(), &sbom.SBOM{Components: []sbom.Component{
		{Name: "chrome", Version: "130.0", Ecosystem: "apps", PURL: "pkg:generic/apps/chrome@130.0"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 || len(res.Warnings) != 1 {
		t.Fatalf("got %+v %+v, want zero findings and one warning", res.Findings, res.Warnings)
	}
	if !strings.Contains(res.Warnings[0].Reason, "unreachable") {
		t.Errorf("warning must say why: %+v", res.Warnings[0])
	}
}

// An installed app missing from the registry inventory on a LATER scan
// must not resurrect stale cache entries: the cache is complete or dead.
func TestCacheCompleteOrDead(t *testing.T) {
	isolateCache(t)
	path, err := cachePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	stale := cached{FetchedAt: time.Now().UTC(), Latest: map[string]string{"chrome": "1.0"}}
	b, _ := json.Marshal(stale)
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	// Asking only about firefox: the cache knows nothing about firefox,
	// so it must be rejected and the fetch redone.
	if m := cachedLatest(path, []string{"firefox"}); m != nil {
		t.Fatalf("incomplete cache accepted: %v", m)
	}
	if m := cachedLatest(path, []string{"chrome"}); m == nil || m["chrome"] != "1.0" {
		t.Fatalf("complete cache rejected: %v", m)
	}
}

// --- helpers -----------------------------------------------------------

// isolateCache points the user cache dir at a fresh temp dir (both spell:
// os.UserCacheDir reads LOCALAPPDATA on Windows, XDG_CACHE_HOME/HOME on
// unix). The machine's REAL apps.json must never shadow a fixture.
func isolateCache(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("LOCALAPPDATA", tmp) // windows
	t.Setenv("XDG_CACHE_HOME", tmp)
	t.Setenv("HOME", tmp)
	t.Setenv("USERPROFILE", tmp)
}

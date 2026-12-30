package nodejs

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/devsec-audit/devsec-audit/internal/sbom"
)

// The fixture is the REAL December 2026 post, captured from
// raw.githubusercontent.com (repo rule: test data from the real source,
// never typed from memory).
func fixture(t *testing.T) []Advisory {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "december-2026-security-releases.md"))
	if err != nil {
		t.Fatal(err)
	}
	return Parse(b, "december-2026-security-releases")
}

func TestParseCount(t *testing.T) {
	advs := fixture(t)
	if len(advs) != 17 {
		t.Fatalf("parsed %d advisories, want 17", len(advs))
	}
}

func byCVE(advs []Advisory, cve string) Advisory {
	for _, a := range advs {
		if a.CVE == cve {
			return a
		}
	}
	return Advisory{}
}

func TestParseFields(t *testing.T) {
	advs := fixture(t)

	a := byCVE(advs, "CVE-2026-143941")
	if a.Severity != "high" {
		t.Errorf("143941 severity = %q, want high", a.Severity)
	}
	if a.Title == "" || a.Title == "HTTP/2" {
		t.Errorf("143941 title not cleaned: %q", a.Title)
	}
	if len(a.Majors) != 3 || a.Majors[0] != 22 || a.Majors[1] != 24 || a.Majors[2] != 26 {
		t.Errorf("143941 majors = %v, want [22 24 26]", a.Majors)
	}
	if a.Fixed[26] != "26.15.0" || a.Fixed[24] != "24.24.0" || a.Fixed[22] != "22.24.0" {
		t.Errorf("143941 fixed = %v", a.Fixed)
	}

	// 26.x and 24.x only, 22.x untouched.
	if m := byCVE(advs, "CVE-2026-143936").Majors; len(m) != 2 {
		t.Errorf("143936 majors = %v, want 26 and 24 only", m)
	}
	// 26.x only: a 24.x runtime must not match.
	if m := byCVE(advs, "CVE-2026-143946").Majors; len(m) != 1 || m[0] != 26 {
		t.Errorf("143946 majors = %v, want [26]", m)
	}
	// Low severity exists.
	if byCVE(advs, "CVE-2026-123873").Severity != "low" {
		t.Error("123873 severity != low")
	}
	// The stress case: title carries a parent CVE and a version, only the
	// trailing parenthesized CVE counts.
	if a := byCVE(advs, "CVE-2026-143937"); a.Severity != "medium" {
		t.Errorf("143937 (parent-CVE-in-title case) severity = %q", a.Severity)
	}
	if byCVE(advs, "CVE-2026-123872").CVE != "" {
		t.Error("parent CVE mentioned in a title must not become an advisory")
	}
}

func TestAffected(t *testing.T) {
	advs := Collapse(fixture(t))
	a := byCVE(advs, "CVE-2026-143941") // 22/24/26, fixed 22.24.0 24.24.0 26.15.0
	cases := []struct {
		version string
		want    bool
	}{
		{"26.13.0", true},  // the nvm node on the reference machine
		{"26.15.0", false}, // the fix itself
		{"26.15.1", false}, // past the fix
		{"24.22.1", true},  // the mise node on the reference machine
		{"24.24.0", false},
		{"22.20.0", true},
		{"20.11.0", false}, // line not listed
	}
	for _, c := range cases {
		if got := a.Affected(c.version); got != c.want {
			t.Errorf("Affected(%q) = %v, want %v", c.version, got, c.want)
		}
	}
	// 26.x-only advisory must not touch a 24.x runtime.
	if byCVE(advs, "CVE-2026-143946").Affected("24.22.1") {
		t.Error("143946 is 26.x-only but matched 24.22.1")
	}
}

func TestAffectedEOLLine(t *testing.T) {
	// A post that fixes nothing for the listed line: EOL lines are always
	// affected, with no fix to point to.
	a := Advisory{CVE: "CVE-X", Majors: []int{18}, Fixed: map[int]string{}}
	if !a.Affected("18.20.4") {
		t.Error("EOL line must be affected")
	}
	if a.FixFor("18.20.4") != "" {
		t.Error("EOL line has no fix to report")
	}
}

func TestCollapseKeepsHighestFix(t *testing.T) {
	two := []Advisory{
		{CVE: "CVE-1", Majors: []int{24}, Fixed: map[int]string{24: "24.10.0"}},
		{CVE: "CVE-1", Majors: []int{24}, Fixed: map[int]string{24: "24.20.0"}},
	}
	got := Collapse(two)
	if len(got) != 1 || got[0].Fixed[24] != "24.20.0" {
		t.Errorf("collapse = %+v, want the higher fix", got)
	}
}

// A blind source warns: node runtimes in scope, feed unreachable. Silence
// would make a broken feed and a clean machine indistinguishable.
func TestAuditWarnsWhenFeedUnreachable(t *testing.T) {
	// HOME (and the cache under it) must not leak machine state in.
	t.Setenv("HOME", t.TempDir())        // unix
	t.Setenv("USERPROFILE", t.TempDir()) // windows: os.UserHomeDir reads USERPROFILE
	t.Setenv("XDG_CACHE_HOME", t.TempDir()) // unix
	t.Setenv("LOCALAPPDATA", t.TempDir()) // windows: os.UserCacheDir reads %LocalAppData%
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)

	oldURL, oldBase := postsURL, postBase
	postsURL, postBase = srv.URL+"/contents", srv.URL+"/raw/"
	t.Cleanup(func() { postsURL, postBase = oldURL, oldBase })

	bom := &sbom.SBOM{Components: []sbom.Component{
		{Name: "node", Version: "26.13.0", Ecosystem: "nvm", PURL: "pkg:generic/node@26.13.0"},
	}}
	res, err := New().Audit(t.Context(), bom)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Errorf("unreachable feed produced findings: %+v", res.Findings)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0].Reason, "feed unavailable") {
		t.Fatalf("got warnings %+v, want one feed-unavailable warning", res.Warnings)
	}
}

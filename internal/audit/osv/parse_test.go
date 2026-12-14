package osv

import (
	"os"
	"strings"
	"testing"
)

// TestParse runs against a real OSV response for pkg:npm/minimist@0.2.1.
func TestParse(t *testing.T) {
	f, err := os.Open("testdata/query.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fs, err := Parse(f, "pkg:npm/minimist@0.2.1", "0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(fs), fs)
	}
	f0 := fs[0]
	if f0.ID != "GHSA-xvch-5gv4-984h" || f0.Source != "osv" || f0.Component != "pkg:npm/minimist@0.2.1" {
		t.Errorf("got %+v", f0)
	}
	if f0.Severity != "critical" {
		t.Errorf("severity: got %q, want critical", f0.Severity)
	}
	if len(f0.References) == 0 {
		t.Errorf("no references in %+v", f0)
	}
}

func TestSeverity(t *testing.T) {
	for in, want := range map[string]string{"LOW": "low", "MODERATE": "medium", "HIGH": "high", "CRITICAL": "critical", "": "medium", "weird": "medium"} {
		if got := severity(in); got != want {
			t.Errorf("severity(%q) = %q, want %q", in, got, want)
		}
	}
}

// MAL entries pin exact versions but carry an open ECOSYSTEM range, so OSV
// answers them for every queried version (verified live: MAL-2025-191158
// returns even for 9.9.9). The pinned list must win: 1.0.8 is clean,
// 1.0.9 is not, and an empty or bounded range keeps OSV's verdict.
func TestParseSkipsVersionsOutsidePin(t *testing.T) {
	body := `{"vulns":[{"id":"MAL-1","affected":[{"package":{"ecosystem":"VSCode","name":"x.y"},"versions":["1.0.9","1.0.91"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}]}`
	for version, want := range map[string]int{"1.0.8": 0, "1.0.9": 1, "1.0.91": 1} {
		fs, err := Parse(strings.NewReader(body), "pkg:generic/x.y@"+version, version)
		if err != nil {
			t.Fatal(err)
		}
		if len(fs) != want {
			t.Errorf("version %s: got %d findings, want %d", version, len(fs), want)
		}
	}
	// No pinned versions (or an ended range): OSV's own match stands.
	bounded := `{"vulns":[{"id":"GHSA-1","affected":[{"versions":["2.0.0"],"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]}]}]}`
	fs, err := Parse(strings.NewReader(bounded), "pkg:npm/a@1.0.0", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Errorf("bounded range must still match: got %d findings, want 1", len(fs))
	}
}

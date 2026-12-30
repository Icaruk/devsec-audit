package swift

import (
	"os"
	"path/filepath"
	"testing"
)

// The fixture is a REAL Package.resolved (v3) from pointfreeco's
// swift-composable-architecture. Pins without a version and a local path
// pin are covered by the inline v1 test.
func TestParseRealV3(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "Package.resolved"))
	if err != nil {
		t.Fatal(err)
	}
	pkgs := Parse(b)
	if len(pkgs) < 10 {
		t.Fatalf("parsed %d pins, expected the whole fixture: %+v", len(pkgs), pkgs)
	}
	found := false
	for _, p := range pkgs {
		if p.Name == "swift-case-paths" && p.Version == "1.11.0" {
			found = true
			if p.Ecosystem != "swift" || p.Namespace != "github.com/pointfreeco" {
				t.Errorf("case-paths identity wrong: %+v", p)
			}
		}
	}
	if !found {
		t.Errorf("swift-case-paths@1.11.0 not parsed: %+v", pkgs)
	}
}

// v1 shape (Xcode 11-13): object.pins with package + repositoryURL.
// Branch pins (no version) and local path packages are skipped.
func TestParseV1(t *testing.T) {
	doc := []byte(`{
		"object": {
			"pins": [
				{
					"package": "Alamofire",
					"repositoryURL": "https://github.com/Alamofire/Alamofire.git",
					"state": {"branch": null, "revision": "abc", "version": "5.8.1"}
				},
				{
					"package": "main-branch",
					"repositoryURL": "https://github.com/example/main-branch",
					"state": {"branch": "main", "revision": "def", "version": null}
				},
				{
					"package": "Local",
					"repositoryURL": "file:///Users/me/Local",
					"state": {"revision": "123", "version": "1.0.0"}
				}
			],
			"version": 1
		}
	}`)
	pkgs := Parse(doc)
	if len(pkgs) != 1 {
		t.Fatalf("parsed %d, want 1: %+v", len(pkgs), pkgs)
	}
	if pkgs[0].Name != "Alamofire" || pkgs[0].Namespace != "github.com/Alamofire" ||
		pkgs[0].Version != "5.8.1" || pkgs[0].Ecosystem != "swift" {
		t.Errorf("v1 pin wrong: %+v", pkgs[0])
	}
}

func TestRepoIdentity(t *testing.T) {
	cases := []struct{ in, ns, name string }{
		{"https://github.com/apple/swift-nio.git", "github.com/apple", "swift-nio"},
		{"https://github.com/pointfreeco/swift-case-paths", "github.com/pointfreeco", "swift-case-paths"},
		{"git@github.com:apple/swift-nio.git", "github.com/apple", "swift-nio"},
		{"https://gitlab.com/group/sub/repo.git", "gitlab.com/group/sub", "repo"},
	}
	for _, c := range cases {
		ns, name, ok := repoIdentity(c.in)
		if !ok || ns != c.ns || name != c.name {
			t.Errorf("repoIdentity(%q) = %q, %q, %v; want %q, %q", c.in, ns, name, ok, c.ns, c.name)
		}
	}
	for _, bad := range []string{"", "/Users/me/Local", "file:///tmp/x", "https://github.com/only-owner"} {
		if _, _, ok := repoIdentity(bad); ok {
			t.Errorf("repoIdentity(%q) should fail", bad)
		}
	}
}

func TestCollect(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)        // unix
	t.Setenv("USERPROFILE", home) // windows: os.UserHomeDir reads USERPROFILE
	proj := filepath.Join(home, "work", "app")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	doc := `{"pins":[{"identity":"swift-nio","location":"https://github.com/apple/swift-nio.git","state":{"revision":"x","version":"2.62.0"}}],"version":2}`
	if err := os.WriteFile(filepath.Join(proj, "Package.resolved"), []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	pkgs, err := New().Collect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 1 || pkgs[0].Name != "swift-nio" || pkgs[0].Version != "2.62.0" {
		t.Fatalf("pin not collected: %+v", pkgs)
	}
	if want := "Package.resolved: "; len(pkgs[0].Source) <= len(want) || pkgs[0].Source[:len(want)] != want {
		t.Errorf("provenance lost: %q", pkgs[0].Source)
	}
}

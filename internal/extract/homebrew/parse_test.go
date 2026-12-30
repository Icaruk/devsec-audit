package homebrew

import (
	"os"
	"path/filepath"
	"testing"
)

// Real output of the reference machine: 128 formulae, 4 casks.
func realList(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "brew-list.json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseRealFormulae(t *testing.T) {
	pkgs := Parse(realList(t))
	if len(pkgs) < 100 {
		t.Fatalf("parsed %d formulae, want >= 100", len(pkgs))
	}
	var jq, aom *struct {
		Name, Version, Ecosystem string
	}
	for _, p := range pkgs {
		if p.Name == "jq" {
			if p.Ecosystem != "homebrew" || p.Version == "" {
				t.Errorf("jq = %+v", p)
			}
		}
		if p.Name == "aom" {
			if p.Ecosystem != "homebrew" || p.Version == "" {
				t.Errorf("aom = %+v", p)
			}
		}
	}
	_ = jq
	_ = aom
}

func TestParseRealCasks(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "brew-casks.json"))
	if err != nil {
		t.Fatal(err)
	}
	pkgs := Parse(b)
	if len(pkgs) != 4 {
		t.Fatalf("parsed %d casks, want 4", len(pkgs))
	}
	for _, p := range pkgs {
		if p.Ecosystem != "homebrew" || p.Source != "brew cask" {
			t.Errorf("cask = %+v", p)
		}
	}
	// ngrok's cask version carries junk after the comma.
	for _, p := range pkgs {
		if p.Name == "ngrok" {
			if p.Version != "3.39.16" {
				t.Errorf("ngrok version = %q, want the pre-comma part", p.Version)
			}
		}
	}
}

func TestCleanVersion(t *testing.T) {
	cases := []struct{ in, want string }{
		{"3.39.16,6jfPuXZimW,a", "3.39.16"},
		{"26.15.1_2", "26.15.1"},
		{"1.8.2", "1.8.2"},
		{"20190702_1", "20190702"},
	}
	for _, c := range cases {
		if got := cleanVersion(c.in); got != c.want {
			t.Errorf("cleanVersion(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

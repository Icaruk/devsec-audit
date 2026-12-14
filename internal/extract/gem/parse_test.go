package gem

import (
	"os"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	b, err := os.ReadFile("testdata/list.txt")
	if err != nil {
		t.Fatal(err)
	}
	pkgs := Parse(b)
	if len(pkgs) == 0 {
		t.Fatal("got no packages")
	}
	got := map[string]string{}
	for _, p := range pkgs {
		got[p.Name] = p.Version
		if strings.Contains(p.Version, " ") || strings.Contains(p.Version, "default:") {
			t.Errorf("bad version in %+v", p)
		}
	}
	for name, want := range map[string]string{"bundler": "2.4.19", "json": "2.6.3", "rack": "1.6.11", "net-imap": "0.3.4.1"} {
		if got[name] != want {
			t.Errorf("%s: got %q, want %q", name, got[name], want)
		}
	}
}

func TestParsePrefersInstalledOverDefault(t *testing.T) {
	pkgs := Parse([]byte("rack (2.2.6.4, default: 1.6.11)\n"))
	if len(pkgs) != 1 || pkgs[0].Version != "2.2.6.4" {
		t.Errorf("got %+v, want rack 2.2.6.4", pkgs)
	}
}

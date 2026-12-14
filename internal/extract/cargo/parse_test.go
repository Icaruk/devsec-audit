package cargo

import (
	"os"
	"testing"
)

func TestParse(t *testing.T) {
	b, err := os.ReadFile("testdata/list.txt")
	if err != nil {
		t.Fatal(err)
	}
	pkgs := Parse(b)
	if len(pkgs) != 2 {
		t.Fatalf("got %d packages, want 2: %+v", len(pkgs), pkgs)
	}
	if pkgs[0].Name != "sqz-cli" || pkgs[0].Version != "1.0.8" || pkgs[0].Ecosystem != "cargo" {
		t.Errorf("got %+v", pkgs[0])
	}
}

// A crate installed from a local path prints "name v1.0.0 (/path):".
func TestParsePathInstall(t *testing.T) {
	out := "dsa-hello v0.1.0 (/src/cargo-hello):\n    dsa-hello\nremote v1.2.3:\n    remote\n"
	pkgs := Parse([]byte(out))
	if len(pkgs) != 2 {
		t.Fatalf("got %d packages, want 2: %+v", len(pkgs), pkgs)
	}
	if pkgs[0].Name != "dsa-hello" || pkgs[0].Version != "0.1.0" {
		t.Errorf("got %+v", pkgs[0])
	}
}

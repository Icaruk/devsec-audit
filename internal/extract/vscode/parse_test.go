package vscode

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseManifest(t *testing.T) {
	for _, dir := range []string{"microsoft.example-1.0.0", "evilcorp.stealer-1.0.0"} {
		b, err := os.ReadFile(filepath.Join("testdata", "extensions", dir, "package.json"))
		if err != nil {
			t.Fatal(err)
		}
		p, ok := ParseManifest(b, dir)
		if !ok {
			t.Fatalf("%s: not parsed", dir)
		}
		if p.Name != dir[:len(dir)-len("-1.0.0")] || p.Version != "1.0.0" || p.Source != dir {
			t.Errorf("%s: got %+v", dir, p)
		}
	}
}

func TestParseManifestInvalid(t *testing.T) {
	for _, in := range []string{"nope", `{"name":"x"}`, `{"version":"1.0.0"}`} {
		if _, ok := ParseManifest([]byte(in), "d"); ok {
			t.Errorf("%q should not parse", in)
		}
	}
}

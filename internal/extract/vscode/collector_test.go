package vscode

import (
	"os"
	"path/filepath"
	"testing"
)

// collectFrom separates a leftover folder (on disk, absent from
// extensions.json) from an actively installed one. This is the orphan
// detection the codeinklingon MAL case asked for.
func TestCollectMarksOrphans(t *testing.T) {
	home := t.TempDir()
	extDir := filepath.Join(home, ".vscode", "extensions")
	manifest := func(name, id string) string {
		return `{"name":"` + name + `","version":"1.0.0","publisher":"` + id + `"}`
	}
	for _, folder := range []string{"active-1.0.0", "orphan-9.9.9"} {
		if err := os.MkdirAll(filepath.Join(extDir, folder), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(extDir, "active-1.0.0", "package.json"), []byte(manifest("active", "pub")), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(extDir, "orphan-9.9.9", "package.json"), []byte(manifest("orphan", "pub")), 0o644); err != nil {
		t.Fatal(err)
	}
	// The editor's authoritative list: only the active folder is installed.
	list := `[{"identifier":{"id":"pub.active"},"version":"1.0.0","relativeLocation":"active-1.0.0","location":{"path":"active-1.0.0"}}]`
	if err := os.WriteFile(filepath.Join(extDir, "extensions.json"), []byte(list), 0o644); err != nil {
		t.Fatal(err)
	}

	var c collector
	pkgs := c.collectFrom(home)
	if len(pkgs) != 2 {
		t.Fatalf("got %d packages, want 2", len(pkgs))
	}
	byName := map[string]bool{}
	for _, p := range pkgs {
		if p.Installed == nil {
			t.Errorf("%s: installed state unknown, want true/false", p.Name)
			continue
		}
		byName[p.Name+":"+map[bool]string{true: "in", false: "out"}[*p.Installed]] = true
	}
	if !byName["pub.active:in"] || !byName["pub.orphan:out"] {
		t.Errorf("active/orphan states wrong: %v", byName)
	}
}

// An editor without extensions.json: no state is known, nothing is marked.
func TestCollectWithoutManifestList(t *testing.T) {
	home := t.TempDir()
	extDir := filepath.Join(home, ".cursor", "extensions")
	if err := os.MkdirAll(filepath.Join(extDir, "solo-1.0.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(extDir, "solo-1.0.0", "package.json"), []byte(`{"name":"solo","version":"1.0.0","publisher":"pub"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	var c collector
	pkgs := c.collectFrom(home)
	if len(pkgs) != 1 || pkgs[0].Installed != nil {
		t.Errorf("no extensions.json means unknown state, got %+v", pkgs)
	}
}

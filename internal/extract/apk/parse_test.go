package apk

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// The documented apk-tools database format. On a real Alpine system the
// file lives at /lib/apk/db/installed.
func TestParse(t *testing.T) {
	doc := []byte(`
P:musl
V:1.2.4-r2
I:393216
o:musl

P:busybox
V:1.36.1-r5
o:busybox

P:broken-block
I:8192
`)
	pkgs := Parse(doc)
	if len(pkgs) != 2 {
		t.Fatalf("parsed %d, want 2: %+v", len(pkgs), pkgs)
	}
	if pkgs[0].Name != "musl" || pkgs[0].Version != "1.2.4-r2" || pkgs[0].Ecosystem != "apk" {
		t.Errorf("musl wrong: %+v", pkgs[0])
	}
}

// The collector needs the vbranch: without VERSION_ID nothing is
// collected (un-auditable inventory is not collected).
func TestCollect(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)        // unix
	t.Setenv("USERPROFILE", home) // windows: os.UserHomeDir reads USERPROFILE

	db := filepath.Join(home, "db")
	if err := os.WriteFile(db, []byte("P:busybox\nV:1.36.1-r5\n\nP:musl\nV:1.2.4-r2\n\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldDB, oldBranch := dbPath, branch
	dbPath = db
	branch = func() (string, bool) { return "3.19", true }
	t.Cleanup(func() { dbPath, branch = oldDB, oldBranch })

	pkgs, err := New().Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 2 {
		t.Fatalf("collected %d, want 2: %+v", len(pkgs), pkgs)
	}
	for _, p := range pkgs {
		if p.Namespace != "alpine:v3.19" {
			t.Errorf("vbranch namespace missing: %+v", p)
		}
	}
}

func TestCollectWithoutBranch(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)        // unix
	t.Setenv("USERPROFILE", home) // windows: os.UserHomeDir reads USERPROFILE
	db := filepath.Join(home, "db")
	if err := os.WriteFile(db, []byte("P:busybox\nV:1.36.1-r5\n\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldDB, oldBranch := dbPath, branch
	dbPath = db
	branch = func() (string, bool) { return "", false }
	t.Cleanup(func() { dbPath, branch = oldDB, oldBranch })

	pkgs, err := New().Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 0 {
		t.Errorf("without the vbranch nothing is collectable: %+v", pkgs)
	}
}

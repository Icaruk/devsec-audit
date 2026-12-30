package gradle

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Lockfile lines in the documented format.
func TestParseLockfile(t *testing.T) {
	doc := []byte(`
# This is a Gradle generated file for dependency locking.
# Manual edits can break the build and are not advised.
com.google.guava:guava:32.1.3-jre=compileClasspath,runtimeClasspath
org.slf4j:slf4j-api:2.0.9=compileClasspath
empty=
bad:line=compileClasspath
`)
	pkgs := ParseLockfile(doc)
	if len(pkgs) != 2 {
		t.Fatalf("parsed %d, want 2: %+v", len(pkgs), pkgs)
	}
	if pkgs[0].Namespace != "com.google.guava" || pkgs[0].Name != "guava" || pkgs[0].Version != "32.1.3-jre" {
		t.Errorf("guava wrong: %+v", pkgs[0])
	}
	if pkgs[0].Ecosystem != "maven" {
		t.Errorf("lockfile artifacts must be maven ecosystem: %+v", pkgs[0])
	}
}

// The cache walk: nested groups (org/springframework/boot), a
// single-artifact group, and version dirs starting with a digit.
func TestCollectCache(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)        // unix
	t.Setenv("USERPROFILE", home) // windows: os.UserHomeDir reads USERPROFILE
	root := filepath.Join(home, ".gradle", "caches", "modules-2", "files-2.1")

	mk := func(segs ...string) string {
		p := filepath.Join(append([]string{root}, segs...)...)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// The group is one dotted directory: files-2.1/<group>/<artifact>/<version>.
	mk("org.springframework.boot", "spring-boot", "3.2.0", "abc", "spring-boot-3.2.0.jar")
	mk("org.springframework.boot", "spring-boot-autoconfigure", "3.2.0")
	mk("com.example.onlylib", "onlylib", "1.0.0", "def", "onlylib-1.0.0.jar")
	// A file (not dir) among the levels: ignored.
	if err := os.WriteFile(filepath.Join(mk("io.noise"), "readme.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	pkgs, err := New().Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, p := range pkgs {
		if p.Ecosystem != "maven" {
			t.Errorf("cache artifacts must be maven ecosystem: %+v", p)
		}
		got[p.Namespace+":"+p.Name+":"+p.Version] = true
	}
	want := []string{
		"org.springframework.boot:spring-boot:3.2.0",
		"org.springframework.boot:spring-boot-autoconfigure:3.2.0",
		"com.example.onlylib:onlylib:1.0.0",
	}
	for _, w := range want {
		if !got[w] {
			t.Errorf("missing %s in %v", w, got)
		}
	}
	if len(pkgs) != len(want) {
		t.Errorf("collected %d, want %d: %v", len(pkgs), len(want), got)
	}
}

func TestCollectLockfiles(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)        // unix
	t.Setenv("USERPROFILE", home) // windows: os.UserHomeDir reads USERPROFILE
	proj := filepath.Join(home, "work", "svc")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, "gradle.lockfile"), []byte(
		"org.jetbrains.kotlin:kotlin-stdlib:1.9.22=compileClasspath\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pkgs, err := New().Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 1 || pkgs[0].Namespace != "org.jetbrains.kotlin" || pkgs[0].Version != "1.9.22" {
		t.Fatalf("lockfile artifact wrong: %+v", pkgs)
	}
	if want := "gradle.lockfile: "; len(pkgs[0].Source) < len(want) || pkgs[0].Source[:len(want)] != want {
		t.Errorf("provenance lost: %q", pkgs[0].Source)
	}
}

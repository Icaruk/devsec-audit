package jetbrains

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A real plugin.xml shape (IdeaVIM's descriptor, trimmed to identity).
func TestParsePluginXML(t *testing.T) {
	doc := []byte(`<idea-plugin>
  <id>IdeaVIM</id>
  <name>IdeaVim</name>
  <version>2.49.1</version>
  <vendor>JetBrains</vendor>
</idea-plugin>`)
	p, ok := ParsePluginXML(doc)
	if !ok {
		t.Fatal("descriptor not parsed")
	}
	if p.Name != "IdeaVIM" || p.Version != "2.49.1" || p.Ecosystem != "jetbrains" {
		t.Errorf("wrong identity: %+v", p)
	}
	if _, ok := ParsePluginXML([]byte(`<idea-plugin><id>X</id></idea-plugin>`)); ok {
		t.Error("version-less descriptor must not pass")
	}
}

// writePluginJar builds a real jar with a descriptor inside, the way the
// collector reads them.
func writePluginJar(t *testing.T, path, id, version string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("META-INF/plugin.xml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("<idea-plugin><id>" + id + "</id><version>" + version + "</version></idea-plugin>")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCollect(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)        // unix
	t.Setenv("USERPROFILE", home) // windows: os.UserHomeDir reads USERPROFILE
	//nolint:staticcheck // the windows collector reads %APPDATA%\JetBrains; point it at the same fixture tree
	if runtime.GOOS == "windows" {
		t.Setenv("APPDATA", filepath.Join(home, "Library", "Application Support"))
	}

	product := filepath.Join(home, "Library", "Application Support", "JetBrains", "IntelliJIdea2024.3")
	bundled := filepath.Join(product, "plugins", "bundled-lib-plugin", "lib")
	main := filepath.Join(product, "plugins", "IdeaVIM", "lib")
	for _, d := range []string{bundled, main} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// The big jar carries no descriptor; the small one does. The
	// collector tries the smallest first.
	if err := os.WriteFile(filepath.Join(main, "big-dependency.jar"), make([]byte, 4096), 0o644); err != nil {
		t.Fatal(err)
	}
	writePluginJar(t, filepath.Join(main, "ideavim.jar"), "IdeaVIM", "2.49.1")
	writePluginJar(t, filepath.Join(bundled, "lib.jar"), "SomeLib", "1.0")

	pkgs, err := New().Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 2 {
		t.Fatalf("collected %d, want 2: %+v", len(pkgs), pkgs)
	}
	for _, p := range pkgs {
		if !strings.Contains(p.Source, "IntelliJIdea2024.3") {
			t.Errorf("product provenance lost: %q", p.Source)
		}
		if p.Name == "IdeaVIM" && p.Version != "2.49.1" {
			t.Errorf("ideavim wrong: %+v", p)
		}
	}
}

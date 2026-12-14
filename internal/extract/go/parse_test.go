package golang

import (
	"os"
	"testing"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

func TestParse(t *testing.T) {
	b, err := os.ReadFile("testdata/version_m.txt")
	if err != nil {
		t.Fatal(err)
	}
	pkgs := Parse(b, `C:\Users\me\go\bin\cobra-cli.exe`)
	// 1 main module + 16 linked dependencies.
	if len(pkgs) != 17 {
		t.Fatalf("got %d packages, want 17", len(pkgs))
	}
	main := extract.Package{Name: "github.com/spf13/cobra-cli", Version: "1.3.0", Ecosystem: "go", Source: `C:\Users\me\go\bin\cobra-cli.exe`, Repo: "github.com/spf13/cobra-cli"}
	if pkgs[0] != main {
		t.Errorf("got %+v, want %+v", pkgs[0], main)
	}
	for _, p := range pkgs {
		if p.Version == "" || p.Version == "(devel)" || p.Version[0] == 'v' {
			t.Errorf("bad version in %+v", p)
		}
	}
}

func TestParseDevel(t *testing.T) {
	out := "x: go1.22.0\n\tpath\texample.com/x\n\tmod\texample.com/x\t(devel)\n\tdep\tgolang.org/x/text\tv0.3.0\th1:abc\n"
	pkgs := Parse([]byte(out), "x")
	if len(pkgs) != 1 || pkgs[0].Name != "golang.org/x/text" || pkgs[0].Version != "0.3.0" {
		t.Errorf("got %+v, want only golang.org/x/text@0.3.0", pkgs)
	}
}

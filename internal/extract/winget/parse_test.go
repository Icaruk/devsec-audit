//go:build windows

package winget

import (
	"os"
	"testing"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

func TestParse(t *testing.T) {
	// Real `winget list` output captured on a machine with Spanish headers
	// ("Nombre / Version / Origen"), CRLF line endings, one continuous header
	// rule and two rows whose name overflows its column.
	b, err := os.ReadFile("testdata/list.txt")
	if err != nil {
		t.Fatal(err)
	}
	pkgs := Parse(b)
	if len(pkgs) < 270 {
		t.Fatalf("got %d packages, want most of the 281 rows", len(pkgs))
	}
	first := extract.Package{Name: "7zip.7zip", Version: "26.06", Ecosystem: "winget", Source: "winget"}
	if pkgs[0] != first {
		t.Errorf("got %+v, want %+v", pkgs[0], first)
	}
	byName := map[string]string{}
	for _, p := range pkgs {
		byName[p.Name] = p.Version
	}
	for name, want := range map[string]string{
		"Canva.Affinity": "3.3.3.5004",
		"ARP\\User\\X64\\f033a9a74f441924ba39c87a3248ff05": "1.0",
		"Albion.Online":               "",               // printed as "Unknown"
		"Microsoft.VCRedist.2008.x64": "9.0.30729.6161", // overflowed name
	} {
		if got := byName[name]; got != want {
			t.Errorf("%s: got version %q, want %q", name, got, want)
		}
	}
}

func TestParseEnglishHeaders(t *testing.T) {
	out := "Name        Id            Version    Available    Source\r\n" +
		"------------------------------------------------------------------\r\n" +
		"7-Zip       7zip.7zip     26.06                   winget\r\n" +
		"Albion      Albion.Online  Unknown    25.08.27     winget\r\n" +
		"\r\nsome trailing notice\r\n"
	pkgs := Parse([]byte(out))
	if len(pkgs) != 2 {
		t.Fatalf("got %d packages, want 2: %+v", len(pkgs), pkgs)
	}
	if pkgs[0].Version != "26.06" || pkgs[1].Version != "" {
		t.Errorf("got %+v", pkgs)
	}
}

func TestParseNoTable(t *testing.T) {
	if pkgs := Parse([]byte("winget: command not found")); pkgs != nil {
		t.Errorf("got %+v, want nil", pkgs)
	}
}

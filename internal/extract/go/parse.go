package golang

import (
	"regexp"
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// field matches the tab-separated records of `go version -m`:
//
//	path <import path>            (the main package)
//	mod  <module> <version> <sum> (the main module)
//	dep  <module> <version> <sum> (a linked dependency)
var field = regexp.MustCompile(`^\t(path|mod|dep)\t(\S+)(?:\t(\S+))?`)

// Parse reads the output of `go version -m <binary>` for one binary and
// returns its modules. Versions printed as "(devel)" carry no release and
// are skipped; the leading "v" is dropped for purl/OSV. Every package from
// the binary carries in Repo the main PACKAGE import path (the `path`
// line, falling back to the `mod` module): that is what `go install
// <path>@latest` needs to update the tool that embeds them — the mod line
// alone is wrong when the binary lives in a subpackage (cmd/engram).
func Parse(out []byte, binary string) []extract.Package {
	var (
		pkgs     []extract.Package
		mainPath string
		mainMod  string
	)
	for _, l := range strings.Split(string(out), "\n") {
		m := field.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		if m[1] == "path" {
			mainPath = m[2]
		}
		if m[1] == "mod" {
			mainMod = m[2]
		}
		if m[3] == "" || m[3] == "(devel)" {
			continue
		}
		repo := mainPath
		if repo == "" {
			repo = mainMod
		}
		pkgs = append(pkgs, extract.Package{
			Name:      m[2],
			Version:   strings.TrimPrefix(m[3], "v"),
			Ecosystem: "go",
			Source:    binary,
			Repo:      repo,
		})
	}
	return pkgs
}

package golang

import (
	"debug/buildinfo"
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// FromBuildInfo converts the embedded build info of one binary into its
// Go modules: the main module and every linked dependency, with versions
// printed as "(devel)" skipped and the leading "v" dropped for purl/OSV.
// Every package carries the main PACKAGE import path in Repo (the `path`
// equivalent, falling back to the main module): that is what `go install
// <path>@latest` needs to update the tool that embeds them - the module
// alone is wrong when the binary lives in a subpackage (cmd/engram).
func FromBuildInfo(info *buildinfo.BuildInfo, binary string) []extract.Package {
	if info == nil {
		return nil
	}
	repo := info.Path
	if repo == "" {
		repo = info.Main.Path
	}
	mods := make([]struct{ path, version string }, 0, len(info.Deps)+1)
	if info.Main.Path != "" {
		mods = append(mods, struct{ path, version string }{info.Main.Path, info.Main.Version})
	}
	for _, d := range info.Deps {
		if d == nil {
			continue
		}
		mods = append(mods, struct{ path, version string }{d.Path, d.Version})
	}
	var pkgs []extract.Package
	for _, m := range mods {
		if m.path == "" || m.version == "" || m.version == "(devel)" {
			continue
		}
		pkgs = append(pkgs, extract.Package{
			Name:      m.path,
			Version:   strings.TrimPrefix(m.version, "v"),
			Ecosystem: "go",
			Source:    binary,
			Repo:      repo,
		})
	}
	return pkgs
}

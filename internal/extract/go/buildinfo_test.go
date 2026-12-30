package golang

import (
	"runtime/debug"
	"testing"
)

func TestFromBuildInfo(t *testing.T) {
	info := &debug.BuildInfo{
		Path: "github.com/spf13/cobra-cli",
		Main: debug.Module{Path: "github.com/spf13/cobra-cli", Version: "v1.3.0"},
		Deps: []*debug.Module{
			{Path: "github.com/spf13/cobra", Version: "v1.8.0"},
			{Path: "example.com/local", Version: "(devel)"},
			{Path: "example.com/empty", Version: ""},
		},
	}
	pkgs := FromBuildInfo(info, `/usr/local/bin/cobra-cli`)
	if len(pkgs) != 2 {
		t.Fatalf("got %d packages, want 2 (main + one dep with a version): %+v", len(pkgs), pkgs)
	}
	if pkgs[0].Name != "github.com/spf13/cobra-cli" || pkgs[0].Version != "1.3.0" ||
		pkgs[0].Ecosystem != "go" || pkgs[0].Source != `/usr/local/bin/cobra-cli` ||
		pkgs[0].Repo != "github.com/spf13/cobra-cli" {
		t.Errorf("main wrong: %+v", pkgs[0])
	}
	// Subpackage main path (cmd/engram): Repo keeps the installable path,
	// not the module root.
	info.Path = "github.com/acme/tool/cmd/engram"
	info.Main = debug.Module{Path: "github.com/acme/tool", Version: "v2.0.0"}
	info.Deps = nil
	pkgs = FromBuildInfo(info, "engram")
	if len(pkgs) != 1 || pkgs[0].Repo != "github.com/acme/tool/cmd/engram" || pkgs[0].Version != "2.0.0" {
		t.Errorf("subpackage main wrong: %+v", pkgs)
	}
	if FromBuildInfo(nil, "x") != nil {
		t.Error("nil build info must yield nothing")
	}
}

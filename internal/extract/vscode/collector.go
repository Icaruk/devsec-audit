// Package vscode collects VS Code-family extensions by reading each
// installed extension's package.json from disk.
package vscode

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the vscode collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "vscode" }

// dirs are the extension dirs of the VS Code family, relative to home.
var dirs = []string{".vscode", ".vscode-insiders", ".cursor", ".windsurf"}

// Collect walks every extension dir; a missing dir just means that editor
// is not installed.
func (c collector) Collect(context.Context) ([]extract.Package, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, nil
	}
	return c.collectFrom(home), nil
}

func (c collector) collectFrom(home string) []extract.Package {
	var pkgs []extract.Package
	for _, d := range dirs {
		extDir := filepath.Join(home, d, "extensions")
		entries, err := os.ReadDir(extDir)
		if err != nil {
			continue
		}
		// active is the editor's authoritative list of installed add-ons
		// (extensions.json). nil = the editor keeps no such list: every
		// folder is taken at face value.
		active := activeFolders(extDir)
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			b, err := os.ReadFile(filepath.Join(extDir, e.Name(), "package.json"))
			if err != nil {
				continue
			}
			// Full path (which editor + which folder): this is what the UI
			// shows as "where it is", so an orphan folder of an uninstalled
			// extension is findable and deletable.
			if p, ok := ParseManifest(b, filepath.Join(extDir, e.Name())); ok {
				if active != nil {
					inst := active[strings.ToLower(e.Name())]
					p.Installed = &inst
				}
				pkgs = append(pkgs, p)
			}
		}
	}
	return pkgs
}

// activeFolders reads extensions.json and returns the on-disk folder names
// the editor accounts for. nil when there is no such file.
func activeFolders(extDir string) map[string]bool {
	b, err := os.ReadFile(filepath.Join(extDir, "extensions.json"))
	if err != nil {
		return nil
	}
	var list []struct {
		RelativeLocation string `json:"relativeLocation"`
		Location         struct {
			Path string `json:"path"`
		} `json:"location"`
	}
	if json.Unmarshal(b, &list) != nil {
		return nil
	}
	set := map[string]bool{}
	for _, item := range list {
		set[strings.ToLower(item.RelativeLocation)] = true
		set[strings.ToLower(filepath.Base(item.Location.Path))] = true
	}
	return set
}

package bun

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// ParseManifest reads a package.json and returns its version.
func ParseManifest(b []byte) (string, bool) {
	var m struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(b, &m) != nil || m.Version == "" {
		return "", false
	}
	return m.Version, true
}

// ParseDir lists the packages installed directly under a node_modules dir,
// scoped ones as "@scope/name". Hidden dirs are skipped.
func ParseDir(dir string) []extract.Package {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var pkgs []extract.Package
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		names := []string{e.Name()}
		if strings.HasPrefix(e.Name(), "@") {
			sub, err := os.ReadDir(filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			names = names[:0]
			for _, s := range sub {
				if s.IsDir() {
					names = append(names, e.Name()+"/"+s.Name())
				}
			}
		}
		for _, n := range names {
			b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(n), "package.json"))
			if err != nil {
				continue
			}
			if v, ok := ParseManifest(b); ok {
				pkgs = append(pkgs, extract.Package{Name: n, Version: v, Ecosystem: "bun", Source: "bun-global"})
			}
		}
	}
	return pkgs
}

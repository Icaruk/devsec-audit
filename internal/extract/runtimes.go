// Version-manager helpers: every runtime version manager (nvm, volta, fnm,
// mise...) keeps one directory per installed runtime version, and the
// collectors for them only differ in the roots and the runtime name.
package extract

import (
	"os"
	"strings"
)

// VersionDirLines lists the immediate subdirectory names of each root
// (~/.nvm/versions/node, ~/.volta/tools/image/node, ...). Missing or
// unreadable roots yield no lines: a manager that is not installed
// produces nothing, never an error.
func VersionDirLines(roots ...string) []byte {
	var names []string
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				names = append(names, e.Name())
			}
		}
	}
	return []byte(strings.Join(names, "\n"))
}

// RuntimesFromDirLines parses version directory names (one per line) into
// runtime packages. A leading "v" and an fnm-style "_suffix" are tolerated;
// lines without a dotted numeric version (aliases, "installation",
// "default") are skipped.
func RuntimesFromDirLines(b []byte, name, ecosystem string) []Package {
	var pkgs []Package
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "v"))
		if i := strings.IndexByte(l, '_'); i > 0 {
			l = l[:i]
		}
		if l == "" || l[0] < '0' || l[0] > '9' || !strings.Contains(l, ".") {
			continue
		}
		pkgs = append(pkgs, Package{Name: name, Version: l, Ecosystem: ecosystem})
	}
	return pkgs
}

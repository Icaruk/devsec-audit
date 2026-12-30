// Package compromised flags installed packages that public IOC feeds list
// as compromised by supply-chain campaigns (Shai-Hulud and successors):
// versions published with stolen credentials or malicious patches that
// OSV's malicious-package entries may not carry yet. The feed is the
// community-maintained compromised-packages list, regenerated into data.go
// by cmd/iocsync. Matching is by ecosystem + name + exact version, so a
// project on a patched release never fires.
//
// ponytail: version match is exact string equality; a feed that starts
// shipping ranges needs a semver compare (internal/version) here.
package compromised

import (
	"sort"
	"strings"
)

// IOC is one compromised release line from the feed.
type IOC struct {
	Ecosystem string // npm, pypi, composer, crates (the feed's spellings)
	Name      string
	Version   string // "*" = every version
}

// ecoToComponents maps the feed's ecosystem spellings to the collector
// ecosystems that produce those components. npm-family collectors all
// emit the same package identities; same for the pypi family.
var ecoToComponents = map[string][]string{
	"npm":      {"npm", "pnpm", "yarn", "bun"},
	"pypi":     {"pip", "uv", "poetry", "conda"},
	"composer": {"composer", "php"},
	"crates":   {"cargo"},
}

// ParseList reads the feed's line format:
//
//	ecosystem:package_name:version   (npm:, pypi:, composer:, crates:)
//	package_name:version             (bare = npm, backward compatibility)
//
// A version of "*" means every version. Comments (#) and blank lines are
// skipped. Anything else is skipped too: a broken feed line must not
// break the build or the scan.
func ParseList(b []byte) []IOC {
	var out []IOC
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(strings.TrimRight(l, "\r"))
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		eco := "npm"
		if i := strings.IndexByte(l, ':'); i > 0 {
			switch l[:i] {
			case "npm", "pypi", "composer", "crates":
				eco = l[:i]
				l = l[i+1:]
			}
		}
		name, ver, ok := strings.Cut(l, ":")
		if !ok || name == "" || ver == "" {
			continue
		}
		out = append(out, IOC{Ecosystem: eco, Name: name, Version: ver})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Version < b.Version
	})
	return out
}

// index maps ecosystem -> package name -> compromised versions, built per
// scan (a few thousand entries: cheaper than statefulness).
type index map[string]map[string][]string

func buildIndex(list []IOC) index {
	idx := index{}
	for _, ioc := range list {
		for _, eco := range ecoToComponents[ioc.Ecosystem] {
			m := idx[eco]
			if m == nil {
				m = map[string][]string{}
				idx[eco] = m
			}
			m[ioc.Name] = append(m[ioc.Name], ioc.Version)
		}
	}
	return idx
}

// compromised reports whether one installed component is on the list.
// npm's "0.0.1-security" placeholder is the registry's auto-published
// tombstone for delisted packages: nobody depends on it on purpose, and
// the feed's "*" entries exclude it by convention.
func (idx index) compromised(eco, name, version string) bool {
	versions := idx[eco][name]
	for _, v := range versions {
		if v == version {
			return true
		}
		if v == "*" && !(eco == "npm" && version == "0.0.1-security") {
			return true
		}
	}
	return false
}

// Pure parsing of yarn.lock files. Classic and Berry lockfiles share the
// same shape, so one parser covers both:
//
//	"lodash@^4.17.0", "lodash@^4.17.20":
//	  version "4.17.21"
//	  resolved "https://..."
//
// Each block resolves one version for one or more specs; the resolved
// version is what is installed, so it is what gets audited.
package yarn

import (
	"regexp"
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

var (
	specRe = regexp.MustCompile(`"([^"]+)"`)
	// Classic writes `version "1.0.2"`, Berry writes `version: 1.0.2`: one
	// regex with an optional colon and quotes covers both dialects.
	versionRe = regexp.MustCompile(`^\s*version\s*:?\s*"?([^"\s]+)"?$`)
)

// Parse extracts one package per lockfile block: the spec's name and the
// block's resolved version, on the npm ecosystem (a real purl type, so
// OSV answers). Alias specs ("foo@npm:bar@^1") keep the installed name
// before the @; Berry's __metadata block has no specs and no version, so
// it naturally contributes nothing.
func Parse(b []byte) []extract.Package {
	var pkgs []extract.Package
	var names []string
	flush := func(version string) {
		if version == "" {
			return
		}
		for _, name := range names {
			if name == "" {
				continue
			}
			pkgs = append(pkgs, extract.Package{
				Name: name, Version: version, Ecosystem: "npm",
			})
		}
	}
	version := ""
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimRight(l, "\r")
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if m := versionRe.FindStringSubmatch(l); m != nil {
			version = m[1]
			continue
		}
		// A header line: specs before the colon, flush the previous block.
		// Classic quotes specs only when they are scoped or multiple; a
		// plain "balanced-match@^1.0.0:" header is unquoted.
		if strings.HasSuffix(l, ":") && !strings.HasPrefix(l, " ") {
			flush(version)
			version, names = "", nil
			if strings.TrimSpace(strings.TrimSuffix(l, ":")) == "__metadata" {
				continue // Berry's metadata block: version 8 is not a package
			}
			specs := specRe.FindAllStringSubmatch(l, -1)
			if len(specs) == 0 {
				for _, s := range strings.Split(strings.TrimSuffix(l, ":"), ", ") {
					if s = strings.TrimSpace(s); s != "" {
						names = appendUnique(names, specName(s))
					}
				}
			} else {
				for _, m := range specs {
					names = appendUnique(names, specName(m[1]))
				}
			}
		}
	}
	flush(version)
	return pkgs
}

// specName takes "name@range" down to the name. The boundary is the FIRST
// @ followed by the range or by an npm: alias target — scanning left to
// right, because a scoped name's leading @ must be skipped and an alias's
// own name ends before its "npm:" part ("foo@npm:bar@^1" -> "foo").
func specName(spec string) string {
	for i := 0; i < len(spec); i++ {
		if spec[i] != '@' {
			continue
		}
		rest := spec[i+1:]
		if rest == "" {
			continue
		}
		if strings.HasPrefix(rest, "npm:") || isRangeStart(rest[0]) {
			return spec[:i]
		}
	}
	return spec
}

// isRangeStart reports whether the character after an @ plausibly opens a
// version range (^, ~, digits, >, <, =, *), and not part of a scoped name.
func isRangeStart(c byte) bool {
	switch {
	case c >= '0' && c <= '9':
		return true
	case c == '^' || c == '~' || c == '>' || c == '<' || c == '=' || c == '*' || c == 'v':
		return true
	}
	return false
}

// appendUnique collects spec names: multiple ranges of the same package
// ("pkg@^1", "pkg@^1.2") resolve to ONE installed version, not two.
func appendUnique(names []string, name string) []string {
	for _, n := range names {
		if n == name {
			return names
		}
	}
	return append(names, name)
}

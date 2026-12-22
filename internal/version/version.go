// Package version compares dotted numeric versions the way the runtime
// and package-manager feeds need: no semver library, no prerelease
// grammar, just major.minor.patch fields where missing fields are zero.
// Unparsable fields read as 0, so a malformed version sorts first: flag
// it, do not hide it.
package version

import (
	"strconv"
	"strings"
)

// Less reports whether a sorts before b.
func Less(a, b string) bool {
	pa, pb := parts(a), parts(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return false
}

// Major returns the first numeric field (0 when unparsable): the field
// release lines and EOL cycles key on.
func Major(v string) int {
	return parts(v)[0]
}

func parts(v string) [3]int {
	var out [3]int
	fs := strings.SplitN(strings.TrimPrefix(strings.TrimSpace(v), "v"), ".", 3)
	for i, f := range fs {
		out[i], _ = strconv.Atoi(f)
	}
	return out
}

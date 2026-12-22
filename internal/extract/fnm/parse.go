package fnm

import (
	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// Parse turns version directory names into node runtime packages. fnm
// v-prefixes its directories; the shared parser also tolerates an
// "_arch"-style suffix in case older layouts surface.
func Parse(b []byte) []extract.Package {
	return extract.RuntimesFromDirLines(b, "node", "fnm")
}

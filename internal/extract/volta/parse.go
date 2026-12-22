package volta

import (
	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// Parse turns image directory names into node runtime packages. Volta does
// not v-prefix its version directories (18.19.1, 22.12.0); the shared
// parser tolerates the prefix anyway, so a future layout change degrades
// gracefully.
func Parse(b []byte) []extract.Package {
	return extract.RuntimesFromDirLines(b, "node", "volta")
}

package nvm

import (
	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// Parse turns version directory names (one per line, v-prefixed) into node
// runtime packages. Pure: the collector's testdata is the real listing of
// the reference machine's ~/.nvm/versions/node.
func Parse(b []byte) []extract.Package {
	return extract.RuntimesFromDirLines(b, "node", "nvm")
}

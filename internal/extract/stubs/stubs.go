// Package stubs reserves the ecosystem ids that have no collector yet, so
// they show up in listings and the config schema. Each becomes a real
// package under internal/extract/<eco> when it is implemented. Ecosystems
// with no vulnerability feed on purpose (conda, pacman, snap, flatpak,
// choco) are NOT listed: un-auditable inventory is not collected.
// cursor and windsurf are not listed either: their extensions flow through
// the vscode collector (the VS Code family shares the extension layout
// and the Marketplace id identity).
package stubs

import "github.com/devsec-audit/devsec-audit/internal/extract"

// IDs lists every ecosystem without a collector.
func IDs() []string {
	return []string{
		"swift", "zed",
	}
}

// Register adds a stub for every id.
func Register() {
	for _, id := range IDs() {
		extract.RegisterStub(id)
	}
}

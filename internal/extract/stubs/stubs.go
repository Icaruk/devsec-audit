// Package stubs reserves the ecosystem ids that have no collector yet, so
// they show up in listings and the config schema. Each becomes a real
// package under internal/extract/<eco> when it is implemented.
package stubs

import "github.com/devsec-audit/devsec-audit/internal/extract"

// IDs lists every ecosystem without a collector.
func IDs() []string {
	return []string{
		"yarn", "poetry", "conda",
		"maven", "gradle", "swift",
		"asdf", "nvm", "rustup", "sdkman",
		"homebrew", "rpm", "apk", "pacman", "snap", "flatpak",
		"choco",
		"cursor", "windsurf", "jetbrains", "zed",
		"mcp",
	}
}

// Register adds a stub for every id.
func Register() {
	for _, id := range IDs() {
		extract.RegisterStub(id)
	}
}

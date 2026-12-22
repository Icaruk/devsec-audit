// Package sbom holds the canonical, ecosystem-agnostic inventory of everything
// installed on the machine. Every downstream stage (audit, persist, send)
// consumes this type, never the raw collector output.
package sbom

import (
	"strings"
	"time"

	"github.com/package-url/packageurl-go"
)

// Component is a single piece of software found on the machine.
type Component struct {
	Name      string   `json:"name"`
	Version   string   `json:"version"`
	Ecosystem string   `json:"ecosystem"`            // npm, cargo, vscode, ...
	Namespace string   `json:"namespace,omitempty"` // purl namespace: the distro for OS packages
	Sources   []string `json:"sources,omitempty"`   // where it was found: a Go binary, an extension dir, a manager
	Repo      string   `json:"repo,omitempty"`      // source repository declared by the manifest (vscode extensions)
	Installed *bool    `json:"installed,omitempty"` // nil = unknown; false = on disk but no longer active (leftover)
	PURL      string   `json:"purl"`                // canonical identity
}

// SBOM is the normalized inventory produced by the normalize stage.
type SBOM struct {
	GeneratedAt time.Time   `json:"generated_at"`
	Components  []Component `json:"components"`
}

// RuntimeEcosystems are the version-manager ecosystems that install
// language runtimes. Identity gating lives here because two audit sources
// (eol, nodejs) ask the same question: is this component the runtime
// itself rather than a random package sharing its name? An npm package
// called "node" is not the Node.js runtime.
var RuntimeEcosystems = map[string]bool{
	"mise": true, "nvm": true, "asdf": true, "volta": true, "fnm": true,
	"homebrew": true, "brew": true, "rustup": true, "sdkman": true,
}

// PURL builds a package URL for a component. namespace is only used by OS
// packages, where it is the distro (pkg:deb/ubuntu/tar); OSV matches on it.
// Ecosystems without a standard purl type (browsers, mcp, ...) fall back to
// "generic".
func PURL(ecosystem, namespace, name, version string) string {
	// Go modules are the rare case where the path IS the name, but the purl
	// spec escapes slashes in the name; the canonical form splits it:
	// pkg:golang/github.com/docker/cli (OSV expects exactly this).
	if purlType(ecosystem) == "golang" {
		if i := strings.LastIndex(name, "/"); i >= 0 {
			namespace, name = name[:i], name[i+1:]
		}
	}
	return packageurl.NewPackageURL(purlType(ecosystem), namespace, name, version, nil, "").ToString()
}

func purlType(ecosystem string) string {
	switch ecosystem {
	case "npm", "pnpm", "yarn", "bun":
		return "npm"
	case "cargo":
		return "cargo"
	case "go":
		return "golang"
	case "gem":
		return "gem"
	case "composer", "php":
		return "composer"
	case "pip", "uv", "poetry", "conda":
		return "pypi"
	case "maven":
		return "maven"
	case "gradle":
		return "gradle"
	case "dotnet", "nuget":
		return "nuget"
	case "swift":
		return "swift"
	case "apk":
		return "apk"
	case "dpkg":
		return "deb"
	case "rpm":
		return "rpm"
	case "pub":
		return "pub" // Dart/Flutter packages: OSV's Pub ecosystem answers to it
	case "pacman":
		return "pacman"
	default:
		return "generic"
	}
}

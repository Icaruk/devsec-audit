// Package mcp collects the MCP servers declared in every AI tool's config
// and maps them to auditable identities. A server invoked as a pinned npm
// or PyPI package (npx pkg@1.2.3, uvx pkg@0.3.0) becomes a real
// npm/pypi package: OSV audits it with zero new code, and normalize dedups
// it against the same package found in any lockfile. Everything else —
// remote urls, docker images, local binaries, unpinned packages — lands on
// the "mcp" ecosystem with an honest "no vulnerability feed" warning from
// the osv source: configured and visible, never silently skipped.
//
// ponytail: unpinned packages now resolve their latest version from the
// registry at collect time (resolveAll); servers the registry cannot
// answer for stay on the honest "mcp" ecosystem. Project-level .mcp.json
// files join through the project walk.
package mcp

import (
	"context"
	"os"
	"path/filepath"
	"runtime"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the MCP config collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "mcp" }

// config is one tool's MCP config file and the JSON key (or TOML shape)
// its servers live under.
type config struct {
	path string
	key  string // "mcpServers" (claude), "servers" (vscode), "mcp" (opencode)
	toml bool   // codex: [mcp_servers.<name>] tables
}

// configs returns every well-known MCP config path for this OS. A missing
// file contributes nothing, never an error.
func configs() []config {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	join := filepath.Join
	var cfgs []config

	// claude code: ~/.claude.json carries a top-level mcpServers key
	cfgs = append(cfgs, config{path: join(home, ".claude.json"), key: "mcpServers"})

	// codex: TOML, all platforms
	cfgs = append(cfgs, config{path: join(home, ".codex", "config.toml"), toml: true})

	// opencode: ~/.config/opencode/opencode.json, all platforms
	cfgs = append(cfgs, config{path: join(home, ".config", "opencode", "opencode.json"), key: "mcp"})

	// claude desktop + VS Code: platform app dirs
	switch runtime.GOOS {
	case "darwin":
		cfgs = append(cfgs,
			config{path: join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"), key: "mcpServers"},
			config{path: join(home, "Library", "Application Support", "Code", "User", "mcp.json"), key: "servers"},
		)
	case "windows":
		if appdata, err := os.UserConfigDir(); err == nil {
			cfgs = append(cfgs,
				config{path: join(appdata, "Claude", "claude_desktop_config.json"), key: "mcpServers"},
				config{path: join(appdata, "Code", "User", "mcp.json"), key: "servers"},
			)
		}
	default:
		cfgs = append(cfgs,
			config{path: join(home, ".config", "Claude", "claude_desktop_config.json"), key: "mcpServers"},
			config{path: join(home, ".config", "Code", "User", "mcp.json"), key: "servers"},
		)
	}
	return cfgs
}

// Collect reads every config and hands its bytes to the parsers. One
// unreadable or malformed file yields no packages, never a scan error.
// Project-scope .mcp.json files (Claude Code reads them at every project
// root) join through the shared home walk.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	var (
		pkgs []extract.Package
		pend []pending
	)
	for _, c := range configs() {
		b, err := os.ReadFile(c.path)
		if err != nil {
			continue
		}
		src := "mcp config: " + c.path
		var found []extract.Package
		var pd []pending
		if c.toml {
			found, pd = parseCodexTOML(b, src)
		} else {
			found, pd = parseJSON(b, c.key, src)
		}
		pkgs = append(pkgs, found...)
		pend = append(pend, pd...)
	}
	for _, path := range extract.WalkLockfiles(ctx, ".mcp.json") {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		found, pd := parseJSON(b, "mcpServers", "mcp config: "+path)
		pkgs = append(pkgs, found...)
		pend = append(pend, pd...)
	}
	return resolveAll(ctx, pkgs, pend), nil
}

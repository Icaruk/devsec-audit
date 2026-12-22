// Pure parsing: JSON configs (claude, VS Code, opencode — three key names,
// one entry shape) and codex's TOML, then one classifier that maps a
// command invocation to an auditable package identity.
package mcp

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"

	"github.com/devsec-audit/devsec-audit/internal/extract"
	"github.com/devsec-audit/devsec-audit/internal/scripts"
)

// entry is one MCP server declaration. command is string (claude, VS Code,
// codex) or array (opencode); remote servers carry url/type instead.
type entry struct {
	Command any           `json:"command"`
	Args    []any         `json:"args"`
	URL     string        `json:"url"`
	Type    string        `json:"type"`
	Env     map[string]any `json:"env"`
}

// ParseJSON extracts the servers under key ("mcpServers", "servers",
// "mcp") and classifies each one. The document is unmarshaled in two
// phases: the tool's own state (preferences, noise, whatever) must not
// break the MCP extraction.
func ParseJSON(b []byte, key, source string) []extract.Package {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil
	}
	raw, ok := doc[key]
	if !ok {
		return nil // config exists but declares no MCP servers
	}
	var servers map[string]entry
	if err := json.Unmarshal(raw, &servers); err != nil {
		return nil
	}
	names := make([]string, 0, len(servers))
	for name := range servers {
		names = append(names, name)
	}
	sort.Strings(names) // deterministic output
	var pkgs []extract.Package
	for _, name := range names {
		e := servers[name]
		pkgs = append(pkgs, classify(name, e.tokens(), e.URL, e.Type, source))
	}
	return pkgs
}

// tokens flattens command (string or array) plus args into the invocation
// the way the tool executes it.
func (e entry) tokens() []string {
	var toks []string
	switch c := e.Command.(type) {
	case string:
		toks = append(toks, c)
	case []any:
		for _, t := range c {
			if s, ok := t.(string); ok {
				toks = append(toks, s)
			}
		}
	}
	for _, a := range e.Args {
		if s, ok := a.(string); ok {
			toks = append(toks, s)
		}
	}
	return toks
}

var (
	tomlSection = regexp.MustCompile(`^\[mcp_servers\.([^\]]+)\]`)
	tomlCommand = regexp.MustCompile(`^command\s*=\s*"([^"]*)"`)
	tomlArgs    = regexp.MustCompile(`^args\s*=\s*\[(.*)\]`)
	tomlString  = regexp.MustCompile(`"([^"]*)"`)
)

// ParseCodexTOML extracts every [mcp_servers.<name>] table: command = "x"
// and args = ["a", "b"], single-line arrays — which is all codex writes
// (verified against a real config, quoted-key tables included). Anything
// outside those tables, including hooks.state with its quoted keys, is
// ignored.
func ParseCodexTOML(b []byte, source string) []extract.Package {
	var (
		pkgs   []extract.Package
		name   string
		tokens []string
	)
	flush := func() {
		if name == "" {
			return
		}
		pkgs = append(pkgs, classify(name, tokens, "", "", source))
		name, tokens = "", nil
	}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if m := tomlSection.FindStringSubmatch(l); m != nil {
			flush()
			name = strings.Trim(m[1], `"`)
			continue
		}
		if name == "" {
			continue
		}
		if m := tomlCommand.FindStringSubmatch(l); m != nil {
			tokens = append(tokens, m[1])
			continue
		}
		if m := tomlArgs.FindStringSubmatch(l); m != nil {
			for _, s := range tomlStrings(m[1]) {
				tokens = append(tokens, s)
			}
		}
	}
	flush()
	return pkgs
}

// tomlStrings returns the quoted strings of an args array, in order.
func tomlStrings(s string) []string {
	var out []string
	for _, m := range tomlString.FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	return out
}

// classify maps one server declaration to its auditable identity. A pinned
// npm/pypi invocation becomes a real package (OSV audits it); everything
// else lands on the "mcp" ecosystem, which the osv source skips with a
// warning instead of querying a feed that cannot answer.
func classify(name string, tokens []string, url, typ, source string) extract.Package {
	if url != "" || typ == "http" || typ == "sse" {
		return extract.Package{Name: name, Ecosystem: "mcp", Source: source + " (remote server)"}
	}
	if len(tokens) == 0 {
		return extract.Package{Name: name, Ecosystem: "mcp", Source: source}
	}

	pkgTokens := func(from int) []string { return tokens[from:] }
	switch tokens[0] {
	case "npx", "bunx":
		return pkgOrMcp(name, pkgTokens(1), "npm", source)
	case "pnpm":
		if len(tokens) > 1 && tokens[1] == "dlx" {
			return pkgOrMcp(name, pkgTokens(2), "npm", source)
		}
	case "npm":
		if len(tokens) > 1 && tokens[1] == "exec" {
			return pkgOrMcp(name, pkgTokens(2), "npm", source)
		}
	case "uvx":
		return pkgOrMcp(name, pkgTokens(1), "pypi", source)
	case "uv":
		switch {
		case len(tokens) > 2 && tokens[1] == "tool" && tokens[2] == "run":
			return pkgOrMcp(name, pkgTokens(3), "pypi", source)
		case len(tokens) > 1 && tokens[1] == "x":
			return pkgOrMcp(name, pkgTokens(2), "pypi", source)
		}
	case "python", "python3":
		if len(tokens) > 2 && tokens[1] == "-m" {
			// python -m runs a module: no version information, so it is
			// honest to leave it un-audited rather than guess.
			return extract.Package{Name: name, Ecosystem: "mcp", Source: source + " (python -m, no version)"}
		}
	case "docker", "podman":
		if len(tokens) > 1 && tokens[1] == "run" {
			return extract.Package{Name: name, Ecosystem: "mcp", Source: source + " (docker image)"}
		}
	}
	return extract.Package{Name: name, Ecosystem: "mcp", Source: source + " (local command)"}
}

// pkgOrMcp finds the package token (first non-flag argument) and splits it
// into name@version. Pinned: a real package of the given ecosystem.
// Unpinned: the "mcp" ecosystem — auditing the wrong version or every
// version would both lie. A homoglyph name (Latin+Cyrillic/Greek mix) is
// the typosquat shape: it names a DIFFERENT package than it reads, so it
// is left unqueried and the source string says why.
func pkgOrMcp(name string, toks []string, eco, source string) extract.Package {
	for _, t := range toks {
		if t == "" || strings.HasPrefix(t, "-") {
			continue
		}
		pkg, ver := splitPkgVersion(t)
		if pkg == "" {
			continue
		}
		if mix, desc := scripts.Mixed(pkg); mix {
			return extract.Package{Name: name, Ecosystem: "mcp", Source: source + " (homoglyph " + desc + " package name: possible typosquat)"}
		}
		if ver == "" {
			return extract.Package{Name: name, Ecosystem: "mcp", Source: source + " (unpinned " + eco + " package)"}
		}
		return extract.Package{Name: pkg, Version: ver, Ecosystem: eco, Source: source}
	}
	return extract.Package{Name: name, Ecosystem: "mcp", Source: source + " (" + eco + " invocation without a package)"}
}

// splitPkgVersion splits "@scope/name@1.2.3" and "ruff@0.3.0": the LAST @
// separates the version when what follows starts with a digit. Scoped
// names keep their leading @.
func splitPkgVersion(tok string) (string, string) {
	// uvx also accepts pkg==1.2.3.
	if i := strings.Index(tok, "=="); i > 0 && i+2 < len(tok) && isDigit(tok[i+2]) {
		return tok[:i], tok[i+2:]
	}
	for i := len(tok) - 1; i > 0; i-- {
		if tok[i] == '@' && i+1 < len(tok) && isDigit(tok[i+1]) {
			return tok[:i], tok[i+1:]
		}
	}
	return tok, ""
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

package mcp

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Server shapes are the documented formats of each tool (claude
// mcpServers, VS Code servers, opencode mcp with a command array); the
// codex fixture is the REAL config of the reference machine, quoted-key
// hooks tables included.

func TestParseJSONClaude(t *testing.T) {
	doc := []byte(`{
		"mcpServers": {
			"memory": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory@1.2.3"]},
			"loose": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-everything"]},
			"fetch": {"command": "uvx", "args": ["mcp-server-fetch@0.6.2"]},
			"remote": {"type": "http", "url": "https://mcp.example.com/sse"},
			"shell": {"command": "/usr/local/bin/custom-mcp"}
		},
		"other": {"noise": true}
	}`)
	pkgs := ParseJSON(doc, "mcpServers", "src")
	if len(pkgs) != 5 {
		t.Fatalf("parsed %d servers, want 5: %+v", len(pkgs), pkgs)
	}
	byName := map[string]int{}
	for i, p := range pkgs {
		byName[p.Name] = i
	}
	mem := pkgs[byName["@modelcontextprotocol/server-memory"]]
	if mem.Ecosystem != "npm" || mem.Version != "1.2.3" {
		t.Errorf("memory = %+v, want npm @1.2.3", mem)
	}
	fetch := pkgs[byName["mcp-server-fetch"]]
	if fetch.Ecosystem != "pypi" || fetch.Version != "0.6.2" {
		t.Errorf("fetch = %+v, want pypi @0.6.2", fetch)
	}
	loose := pkgs[byName["loose"]]
	if loose.Ecosystem != "mcp" {
		t.Errorf("unpinned = %+v, want the honest mcp ecosystem", loose)
	}
	if pkgs[byName["remote"]].Ecosystem != "mcp" {
		t.Errorf("remote url server must be mcp, got %+v", pkgs[byName["remote"]])
	}
	if pkgs[byName["shell"]].Ecosystem != "mcp" {
		t.Errorf("local binary server must be mcp, got %+v", pkgs[byName["shell"]])
	}
}

func TestParseJSONVSCode(t *testing.T) {
	doc := []byte(`{
		"servers": {
			"dockerized": {"command": "docker", "args": ["run", "-i", "--rm", "mcp/dockerized:1.0"]}
		}
	}`)
	pkgs := ParseJSON(doc, "servers", "src")
	if len(pkgs) != 1 || pkgs[0].Ecosystem != "mcp" {
		t.Fatalf("docker server = %+v, want mcp (no image feed)", pkgs)
	}
}

func TestParseJSONOpenCodeCommandArray(t *testing.T) {
	doc := []byte(`{
		"mcp": {
			"pinned": {"type": "local", "command": ["npx", "-y", "@modelcontextprotocol/server-git@2.0.0"]}
		}
	}`)
	pkgs := ParseJSON(doc, "mcp", "src")
	if len(pkgs) != 1 || pkgs[0].Ecosystem != "npm" ||
		pkgs[0].Name != "@modelcontextprotocol/server-git" || pkgs[0].Version != "2.0.0" {
		t.Fatalf("opencode array command = %+v", pkgs)
	}
}

func TestParseJSONNoServers(t *testing.T) {
	if pkgs := ParseJSON([]byte(`{"servers": {}}`), "servers", "src"); len(pkgs) != 0 {
		t.Errorf("empty servers produced %+v", pkgs)
	}
	if pkgs := ParseJSON([]byte(`{"preferences": {}}`), "mcpServers", "src"); len(pkgs) != 0 {
		t.Errorf("config without the key produced %+v", pkgs)
	}
	if pkgs := ParseJSON([]byte(`not json`), "mcpServers", "src"); len(pkgs) != 0 {
		t.Errorf("broken json produced %+v", pkgs)
	}
}

// A homoglyph package name (Latin+Cyrillic mix) is the typosquat shape:
// it names a different package than it reads, so it is never queried —
// the source string says why.
func TestParseJSONHomoglyphPackage(t *testing.T) {
	doc := []byte(`{"mcpServers": {"tool": {"command": "npx", "args": ["-y", "reаct-helper@1.0.0"]}}}`)
	pkgs := ParseJSON(doc, "mcpServers", "src")
	if len(pkgs) != 1 {
		t.Fatalf("parsed %d, want 1: %+v", len(pkgs), pkgs)
	}
	if pkgs[0].Ecosystem != "mcp" {
		t.Errorf("homoglyph must not become a queryable package: %+v", pkgs[0])
	}
	if !strings.Contains(pkgs[0].Source, "homoglyph") || !strings.Contains(pkgs[0].Source, "typosquat") {
		t.Errorf("source must explain the homoglyph: %q", pkgs[0].Source)
	}
}

// Project-scope .mcp.json: Collect picks them up through the home walk.
func TestCollectProjectScope(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.MkdirAll(filepath.Join(home, "proj"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "proj", ".mcp.json"), []byte(
		`{"mcpServers": {"local": {"command": "npx", "args": ["-y", "@scope/server-x@2.1.0"]}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	pkgs, err := New().Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, p := range pkgs {
		if p.Name == "@scope/server-x" && p.Version == "2.1.0" && p.Ecosystem == "npm" {
			if !strings.Contains(p.Source, "proj/.mcp.json") {
				t.Errorf("project provenance lost: %q", p.Source)
			}
			found = true
		}
	}
	if !found {
		t.Errorf("project .mcp.json server not collected: %+v", pkgs)
	}
}

// The REAL codex config of the reference machine: one local-binary server
// plus quoted-key hooks tables that the mini-TOML parser must skip.
func TestParseCodexTOMLReal(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "codex-config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	pkgs := ParseCodexTOML(b, "src")
	if len(pkgs) != 1 {
		t.Fatalf("parsed %d servers, want 1 (sqz): %+v", len(pkgs), pkgs)
	}
	if pkgs[0].Name != "sqz" || pkgs[0].Ecosystem != "mcp" {
		t.Errorf("sqz = %+v, want the honest mcp ecosystem for a local binary", pkgs[0])
	}
	if pkgs[0].Source != "src (local command)" {
		t.Errorf("sqz source = %q", pkgs[0].Source)
	}
}

func TestParseCodexTOMLShapes(t *testing.T) {
	doc := []byte(`
[mcp_servers.docs]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-docs@3.1.4"]

[mcp_servers.python]
command = "uv"
args = ["tool", "run", "mcp-python@0.9.1"]

[mcp_servers.stale]
command = "uvx"
args = ["old-server==1.0.0"]
`)
	pkgs := ParseCodexTOML(doc, "src")
	if len(pkgs) != 3 {
		t.Fatalf("parsed %d, want 3: %+v", len(pkgs), pkgs)
	}
	for _, p := range pkgs {
		switch p.Name {
		case "@modelcontextprotocol/server-docs":
			if p.Ecosystem != "npm" || p.Version != "3.1.4" {
				t.Errorf("docs = %+v", p)
			}
		case "mcp-python":
			if p.Ecosystem != "pypi" || p.Version != "0.9.1" {
				t.Errorf("python = %+v", p)
			}
		case "old-server":
			if p.Ecosystem != "pypi" || p.Version != "1.0.0" {
				t.Errorf("== version not split: %+v", p)
			}
		default:
			t.Errorf("unexpected server %+v", p)
		}
	}
}

func TestSplitPkgVersion(t *testing.T) {
	cases := []struct {
		in, name, ver string
	}{
		{"@scope/pkg@1.2.3", "@scope/pkg", "1.2.3"},
		{"@scope/pkg", "@scope/pkg", ""},
		{"ruff@0.3.0", "ruff", "0.3.0"},
		{"ruff", "ruff", ""},
		{"pkg==2.0.0", "pkg", "2.0.0"},
		{"pkg==notaver", "pkg==notaver", ""},
	}
	for _, c := range cases {
		if n, v := splitPkgVersion(c.in); n != c.name || v != c.ver {
			t.Errorf("splitPkgVersion(%q) = %q, %q; want %q, %q", c.in, n, v, c.name, c.ver)
		}
	}
}

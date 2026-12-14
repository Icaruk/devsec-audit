//go:build !cli

package main

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// updateCommand builds the upgrade command for one component from an
// allowlist. The frontend never sends a raw command: it sends ecosystem,
// name and repo, and this is the only place a command is composed. Only
// manager-verified ecosystems are here (the collector queried the manager,
// so it provably owns the component and its CLI is on PATH); go and vscode
// get "Update manually" in the UI instead.
func updateCommand(ecosystem, name, repo string) string {
	switch ecosystem {
	case "npm":
		return "npm install -g " + name + "@latest"
	case "pnpm":
		return "pnpm add -g " + name
	case "bun":
		return "bun install -g " + name
	case "cargo":
		return "cargo install " + name
	case "pip":
		return "pip install --upgrade " + name
	case "uv":
		return "uv tool upgrade " + name
	case "gem":
		return "gem update " + name
	case "composer":
		return "composer global update " + name
	case "dotnet":
		return "dotnet tool update -g " + name
	case "mise":
		return "mise upgrade " + name
	}
	return ""
}

// updateTimeout bounds one update run; go install compiles, so minutes.
const updateTimeout = 5 * time.Minute

// UpdateComponent runs the update command for one component and returns
// its combined output. The UI shows the tail and asks for a rescan.
func (s *ScanService) UpdateComponent(ecosystem, name, repo string) (string, error) {
	line := updateCommand(ecosystem, name, repo)
	if line == "" {
		return "", fmt.Errorf("no update command for ecosystem %q", ecosystem)
	}
	parts := strings.Fields(line)
	ctx, cancel := context.WithTimeout(context.Background(), updateTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, parts[0], parts[1:]...)
	hideUpdateWindow(cmd)
	out, err := cmd.CombinedOutput()
	tail := string(out)
	if len(tail) > 4000 {
		tail = tail[len(tail)-4000:]
	}
	if err != nil {
		// The output carries the real cause (module not found, toolchain
		// too old...); the UI only sees the rejection message, so embed it.
		return "", fmt.Errorf("%v\n%s", err, strings.TrimRight(tail, "\n"))
	}
	return tail, nil
}

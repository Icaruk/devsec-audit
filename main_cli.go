//go:build cli

package main

import "github.com/devsec-audit/devsec-audit/internal/cli"

// main is the CLI-only entry point (built with `go build -tags cli`). It
// skips the Wails GUI entirely, so the binary has no GUI/webkit deps and no
// embedded frontend. Used for the test container.
func main() {
	cli.Execute()
}

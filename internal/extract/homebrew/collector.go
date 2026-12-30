// Package homebrew collects installed Homebrew formulae and casks via
// `brew list --json --versions` (the flag shape Homebrew 4 answers to:
// plain --json=v2 is "needless" and bare --json demands --versions).
// Works for Linuxbrew unchanged. A missing brew or a failure yields no
// packages, never a scan error.
package homebrew

import (
	"context"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the homebrew collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "homebrew" }

// Collect asks brew for the installed formulae and casks and hands both
// JSON outputs to Parse.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	var pkgs []extract.Package
	for _, args := range [][]string{
		{"list", "--json", "--versions", "--formula"},
		{"list", "--json", "--versions", "--cask"},
	} {
		if out, ok := extract.Run(ctx, "brew", args...); ok {
			pkgs = append(pkgs, Parse(out)...)
		}
	}
	return pkgs, nil
}

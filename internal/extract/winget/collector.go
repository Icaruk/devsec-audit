//go:build windows

// Package winget collects packages visible to winget (Windows only).
package winget

import (
	"context"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// New returns the winget collector.
func New() extract.Collector { return collector{} }

type collector struct{}

func (collector) Ecosystem() string { return "winget" }

// Collect runs winget list and hands its stdout to Parse. A missing tool or a
// failure yields no packages, never a scan error.
func (collector) Collect(ctx context.Context) ([]extract.Package, error) {
	out, ok := extract.Run(ctx, "winget.exe", "list", "--disable-interactivity", "--accept-source-agreements")
	if !ok {
		return nil, nil
	}
	return Parse(out), nil
}

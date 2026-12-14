//go:build !windows

package task

import "github.com/devsec-audit/devsec-audit/internal/extract"

// platformCollectors: none outside Windows (winget and scoop are stubs there).
func platformCollectors() []extract.Collector { return nil }

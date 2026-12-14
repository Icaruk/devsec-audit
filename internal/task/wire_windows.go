//go:build windows

package task

import (
	"github.com/devsec-audit/devsec-audit/internal/extract"
	"github.com/devsec-audit/devsec-audit/internal/extract/scoop"
	"github.com/devsec-audit/devsec-audit/internal/extract/winget"
)

// platformCollectors lists the Windows-only package managers.
func platformCollectors() []extract.Collector {
	return []extract.Collector{scoop.New(), winget.New()}
}

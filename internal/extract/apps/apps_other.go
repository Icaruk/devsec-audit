//go:build !windows && !darwin

package apps

import "github.com/devsec-audit/devsec-audit/internal/extract"

// collectApps is a no-op on Linux: GUI apps there arrive through the
// package manager, and the dpkg/rpm components already carry distro
// feed coverage. A .desktop file carries no version to audit.
func collectApps() []extract.Package { return nil }

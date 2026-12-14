//go:build !windows

package stubs

import "github.com/devsec-audit/devsec-audit/internal/extract"

// winget and scoop only exist on Windows; reserve their ids elsewhere so
// the ecosystem list is the same on every platform.
func init() {
	extract.RegisterStub("winget")
	extract.RegisterStub("scoop")
}

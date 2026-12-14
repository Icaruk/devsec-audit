//go:build windows && !cli && production

// Package console detaches the console when the GUI starts, so the single
// binary can be built as a console app (CLI output works) without showing a
// console window next to the GUI. Dev builds keep the console for logs.
package console

import "syscall"

// Hide detaches the process from its console. A console the process owns
// (double-click launch) disappears; a terminal it was started from stays.
func Hide() {
	syscall.NewLazyDLL("kernel32.dll").NewProc("FreeConsole").Call()
}

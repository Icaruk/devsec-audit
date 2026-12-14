//go:build windows

package extract

import (
	"os/exec"
	"syscall"
)

// hideWindow keeps package-manager CLI output from flashing console windows
// when the scanner runs from the GUI (windowsgui subsystem). Without it, one
// black window per tool pops up: "looks malicious" is an understatement.
func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
}

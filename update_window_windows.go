//go:build windows && !cli

package main

import (
	"os/exec"
	"syscall"
)

// hideUpdateWindow keeps the updater's console from flashing over the GUI.
const createNoWindow = 0x08000000

func hideUpdateWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
}

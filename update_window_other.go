//go:build !windows && !cli

package main

import "os/exec"

func hideUpdateWindow(*exec.Cmd) {}

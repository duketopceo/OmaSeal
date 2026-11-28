//go:build linux

package main

import (
	"os/exec"
	"syscall"
)

// detachPromptChild puts a GUI prompt child in its own process group and has
// the kernel SIGTERM it if this process dies, so a dialog cannot outlive the
// MCP process that owns the unlock flock.
func detachPromptChild(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGTERM}
}

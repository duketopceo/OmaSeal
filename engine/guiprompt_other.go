//go:build !linux

package main

import "os/exec"

// detachPromptChild is a no-op where Pdeathsig does not exist.
func detachPromptChild(cmd *exec.Cmd) {}

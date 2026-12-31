//go:build darwin || linux

package main

import (
	"os/exec"
	"syscall"
)

func runNotifyGroup(c *exec.Cmd) error {
	// Kill pipelines and background jobs too, not just the shell.
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Cancel = func() error {
		return syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
	}
	return c.Run()
}

func prepareProvider() error {
	dropDumpable()
	return nil
}

func stopProvider(pid uint32) error {
	err := syscall.Kill(int(pid), syscall.SIGTERM)
	if err == syscall.ESRCH {
		return nil
	}
	return err
}

func closeInhibitor(fd int) {
	_ = syscall.Close(fd)
}

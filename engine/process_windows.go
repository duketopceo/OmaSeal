package main

import (
	"errors"
	"os/exec"
)

func runNotifyGroup(*exec.Cmd) error {
	return errors.New("notify_locked_cmd requires a Unix shell and process groups")
}

var errUnixProvider = errors.New("D-Bus Secret Service is unavailable on Windows")

func prepareProvider() error    { return errUnixProvider }
func stopProvider(uint32) error { return errUnixProvider }

func closeInhibitor(int) {
	// A logind Unix FD is never a Windows HANDLE.
	WriteLog("provider: cannot close logind inhibitor: %v", errUnixProvider)
}

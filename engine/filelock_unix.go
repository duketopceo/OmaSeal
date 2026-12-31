//go:build darwin || linux

package main

import (
	"os"
	"syscall"
)

const (
	lockShared    = syscall.LOCK_SH
	lockExclusive = syscall.LOCK_EX
	lockNonblock  = syscall.LOCK_NB
)

func lockFile(f *os.File, mode int) error {
	return syscall.Flock(int(f.Fd()), mode)
}

func unlockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}

func retryGateLock(err error) bool {
	return err == syscall.EWOULDBLOCK || err == syscall.EINTR
}

func openGateFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
}

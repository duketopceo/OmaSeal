package main

import (
	"os"

	"golang.org/x/sys/windows"
)

const (
	lockShared    = 0
	lockExclusive = windows.LOCKFILE_EXCLUSIVE_LOCK
	lockNonblock  = windows.LOCKFILE_FAIL_IMMEDIATELY
)

// The sidecars contain no data. Every reader and writer locks the same
// first byte, even at EOF. The handles are synchronous, not overlapped.
func lockFile(f *os.File, mode int) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), uint32(mode), 0, 1, 0, &windows.Overlapped{})
}

func unlockFile(f *os.File) error {
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &windows.Overlapped{})
}

func retryGateLock(err error) bool {
	return err == windows.ERROR_LOCK_VIOLATION
}

func openGateFile(path string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// Open the leaf itself, not its target. Check the held handle rather
	// than racing a path lookup, and deny delete sharing while it is open.
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_ALWAYS,
		windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		_ = windows.CloseHandle(h)
		return nil, os.ErrPermission
	}
	return os.NewFile(uintptr(h), path), nil
}

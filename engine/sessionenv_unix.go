//go:build !windows

package main

import (
	"os"
	"syscall"
)

// ownerIs reports whether fi is owned by uid.
func ownerIs(fi os.FileInfo, uid int) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == uid
}

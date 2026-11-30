//go:build windows

package main

import "os"

// ownerIs never matches on Windows: there is no login runtime dir or
// session bus to recover there.
func ownerIs(os.FileInfo, int) bool { return false }

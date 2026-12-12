//go:build windows

package main

import "os"

// fileInode has no cheap equivalent in a Windows FileInfo, so log rotation
// is noticed by truncation (the file getting shorter) instead. Windows
// machines send their events through the Event Log collector anyway; file
// tailing there is only for extra text logs an administrator configures.
func fileInode(info os.FileInfo) uint64 {
	return 0
}

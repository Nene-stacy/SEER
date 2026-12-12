//go:build !windows

package main

import (
	"io/fs"
	"syscall"
)

// ownerName is the account that owns a file, as recorded by the file system.
func ownerName(info fs.FileInfo) string {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return userName(int(stat.Uid))
	}
	return ""
}

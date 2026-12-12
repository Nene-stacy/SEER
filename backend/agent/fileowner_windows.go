//go:build windows

package main

import "io/fs"

// ownerName is not available from a Windows FileInfo without opening the
// file's security descriptor. On Windows, who created or changed a file is
// reported by the Event Log (Sysmon event 11, Security event 4663), which
// names the account directly.
func ownerName(info fs.FileInfo) string {
	return ""
}

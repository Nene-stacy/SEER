//go:build windows

package main

import (
	"os"
	"path/filepath"
)

// Where the agent keeps its files on Windows: C:\ProgramData\SEER, which
// the installer restricts to SYSTEM and Administrators because it holds the
// device key and the response journal.
func programDataDir() string {
	if dir := os.Getenv("ProgramData"); dir != "" {
		return filepath.Join(dir, "SEER")
	}
	return `C:\ProgramData\SEER`
}

var (
	defaultConfigPath          = filepath.Join(programDataDir(), "config.json")
	defaultStateDir            = filepath.Join(programDataDir(), "state")
	defaultResponderConfigPath = filepath.Join(programDataDir(), "responder.json")
	// The Windows responder runs inside the agent service, so there is no
	// socket; the value is kept only so shared code has something to show.
	defaultResponderSocket = "in-process"
	defaultJournalPath     = filepath.Join(programDataDir(), "responder", "journal.json")
)

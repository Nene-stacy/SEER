//go:build !windows

package main

// Where the agent keeps its files on Linux.
const (
	defaultConfigPath          = "/etc/seer-agent/config.json"
	defaultStateDir            = "/var/lib/seer-agent"
	defaultResponderConfigPath = "/etc/seer-agent/responder.json"
	defaultResponderSocket     = "/run/seer-responder/responder.sock"
	defaultJournalPath         = "/var/lib/seer-responder/journal.json"
)

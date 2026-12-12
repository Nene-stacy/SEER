//go:build !windows

package main

import (
	"context"
	"fmt"
)

// The network and activity sensors read /proc, utmp, cron and SSH files.
const hostSensorsSupported = true

// startPlatformWorkers starts what only this platform has; on Linux the
// response helper is a separate root process, so there is nothing extra.
func startPlatformWorkers(ctx context.Context, config *Config, records chan<- Record, state *State, status *Status, run func(func())) int {
	return 0
}

// checkPlatform adds platform checks to `seer-agent check`. It returns
// false when the usual log-file checks apply.
func checkPlatform(status *Status) bool { return false }

func runService(configPath string) int {
	fmt.Println("The service command is for Windows. On Linux the agent runs under systemd: systemctl status seer-agent")
	return 2
}

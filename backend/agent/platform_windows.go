//go:build windows

package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"
)

// The network and activity sensors read Linux-only places (/proc, utmp,
// cron, SSH keys). On Windows the same ground is covered by the Event Log:
// logons and sessions (4624/4625), new accounts (4720), scheduled tasks
// (4698), services (7045/4697) and, with Sysmon, network connections.
const hostSensorsSupported = false

func startPlatformWorkers(ctx context.Context, config *Config, records chan<- Record, state *State, status *Status, run func(func())) int {
	startInProcessResponder(ctx)

	collector := &EventLogCollector{
		Source:        newWevtSource(),
		Channels:      channelsFromConfig(config.EventChannels),
		Out:           records,
		State:         state,
		Status:        status,
		Interval:      time.Duration(config.EventPollSeconds) * time.Second,
		FromBeginning: config.FromBeginning,
	}
	run(func() { collector.Run(ctx) })
	workers := 1
	status.SetCoverage("windows_event_log", "on")

	// Which program talks to whom, new listening ports and gateway changes:
	// what Sysmon event 3 gives, without needing Sysmon.
	if config.NetworkEnabled() {
		sensor := newWindowsNetworkSensor(records, state, status, time.Duration(config.NetworkIntervalSeconds)*time.Second)
		run(func() { sensor.Run(ctx) })
		workers++
		status.SetCoverage("network", "on")
	}

	// New ways for a program to start by itself, executables in folders
	// malware favours, hosts-file changes: what Sysmon events 11-13 and
	// Wazuh's integrity monitoring give, without either.
	if config.ActivityEnabled() {
		persistence := newWindowsPersistenceSensor(records, state, status)
		run(func() { persistence.Run(ctx) })
		workers++
		status.SetCoverage("persistence", "on")
	}

	return workers
}

// startInProcessResponder runs the response helper inside the service when
// response was enabled at install time (responder.json exists). Without it
// the courier reports "not ready", and SEER never sends this machine a
// command.
func startInProcessResponder(ctx context.Context) {
	if _, err := os.Stat(defaultResponderConfigPath); err != nil {
		log.Print("response is not enabled on this machine (install with -Response to enable it)")
		return
	}

	cfg, err := LoadResponderConfig(defaultResponderConfigPath)
	if err != nil {
		log.Printf("response helper not started: %v", err)
		return
	}

	run := execRunner{}
	firewall, err := detectFirewall(run)
	if err != nil {
		log.Printf("response helper not started: %v", err)
		return
	}

	responder, err := NewResponder(cfg, firewall, run)
	if err != nil {
		log.Printf("response helper not started: %v", err)
		return
	}

	// Firewall rules survive a reboot on Windows, but an administrator may
	// have removed one; put back every block that should still be active.
	responder.Reconcile()
	setInProcessResponder(responder)
	log.Printf("response helper ready (%s)", firewall.Name())

	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				log.Print("response helper stopping (blocks and locks stay in place until they expire)")
				return
			case <-ticker.C:
				responder.Expire()
			}
		}
	}()
}

// checkPlatform reports, for `seer-agent check`, which Event Log channels
// the agent can read.
func checkPlatform(status *Status) bool {
	source := newWevtSource()
	for _, channel := range defaultEventChannels {
		_, err := source.Newest(channel.Name)
		switch {
		case err == nil:
			fmt.Printf("  reading %s\n", channel.Name)
		case strings.Contains(err.Error(), errChannelMissing.Error()):
			fmt.Printf("  not present: %s (fine; e.g. Sysmon is not installed)\n", channel.Name)
		default:
			fmt.Printf("  WARNING: cannot read %s: %v\n", channel.Name, err)
		}
	}
	return true
}

// runResponder exists on Linux as a separate root service. On Windows the
// helper lives inside the agent service.
func runResponder(configPath string) int {
	fmt.Println("On Windows the response helper runs inside the SEER Agent service.")
	fmt.Println("It is enabled when the agent is installed with -Response.")
	return 2
}

// powershellOutput runs a fixed PowerShell script and returns its output.
// Scripts passed here are constants in this program, never built from
// anything SEER or the network sent.
func powershellOutput(ctx context.Context, script string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()

	command := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "+script)
	output, err := command.Output()
	return strings.TrimSpace(string(output)), err
}

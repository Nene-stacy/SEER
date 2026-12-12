package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"time"
)

var startedAt = time.Now()

type Heartbeat struct {
	Version     string        `json:"version"`
	Hostname    string        `json:"hostname,omitempty"`
	OS          string        `json:"os,omitempty"`
	Kernel      string        `json:"kernel,omitempty"`
	Arch        string        `json:"arch,omitempty"`
	Uptime      int64         `json:"uptime_seconds"`
	AgentUptime int64         `json:"agent_uptime_seconds"`
	Watching    []WatchedFile `json:"watching"`
	LinesSent   int64         `json:"lines_sent"`
	LastError   string        `json:"last_error,omitempty"`
	Unreadable  []string      `json:"unreadable"`

	Listeners        []Listener `json:"listeners"`
	Attribution      string     `json:"attribution,omitempty"`
	TelemetryDropped int64      `json:"telemetry_dropped"`

	Response ResponseStatus    `json:"response"`
	Sessions []Session         `json:"sessions"`
	Coverage map[string]string `json:"coverage"`
}

type WatchedFile struct {
	Kind string `json:"kind"`
	Path string `json:"path"`
}

func buildHeartbeat(status *Status) Heartbeat {
	watching, unreadable, lastError := status.Snapshot()
	listeners, attribution := status.Network()
	sessions, coverage := status.Activity()

	if len(sessions) > 50 {
		sessions = sessions[:50]
	}
	if sessions == nil {
		sessions = []Session{}
	}

	if len(listeners) > 200 {
		listeners = listeners[:200]
	}
	if listeners == nil {
		listeners = []Listener{}
	}

	return Heartbeat{
		Version:     version,
		Hostname:    hostName(),
		OS:          hostOSName(),
		Kernel:      hostKernel(),
		Arch:        hostArch(),
		Uptime:      hostUptimeSeconds(),
		AgentUptime: int64(time.Since(startedAt).Seconds()),
		Watching:    nonNilWatched(watching),
		LinesSent:   status.LinesSent.Load(),
		LastError:   lastError,
		Unreadable:  nonNilStrings(unreadable),

		Listeners:        listeners,
		Attribution:      attribution,
		TelemetryDropped: status.TelemetryDropped.Load(),

		Response: status.Response(),
		Sessions: sessions,
		Coverage: coverage,
	}
}

func nonNilWatched(items []WatchedFile) []WatchedFile {
	if items == nil {
		return []WatchedFile{}
	}
	return items
}

func nonNilStrings(items []string) []string {
	if items == nil {
		return []string{}
	}
	return items
}

// sendHeartbeat returns the device name SEER knows this agent as.
func sendHeartbeat(ctx context.Context, client *Client, status *Status) (string, error) {
	response, err := client.PostJSON(ctx, "/api/v1/agent/heartbeat", buildHeartbeat(status))
	if err != nil {
		return "", err
	}

	if response.Status != 200 {
		return "", fmt.Errorf("SEER answered %d: %s", response.Status, detail(response))
	}

	var parsed struct {
		Device string `json:"device"`
	}
	_ = json.Unmarshal(response.Body, &parsed)

	return parsed.Device, nil
}

func runHeartbeats(ctx context.Context, client *Client, status *Status, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()

	for {
		if _, err := sendHeartbeat(ctx, client, status); err != nil && ctx.Err() == nil {
			log.Printf("heartbeat failed: %v", err)
		}

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// checkReadable reports which configured or detected logs cannot be read.
func checkReadable(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	return file.Close()
}

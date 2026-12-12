//go:build windows

package main

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"syscall"
)

var procGetTickCount64 = syscall.NewLazyDLL("kernel32.dll").NewProc("GetTickCount64")

type windowsOS struct {
	Caption     string `json:"caption"`
	Version     string `json:"version"`
	BuildNumber string `json:"build"`
}

var (
	osMu     sync.Mutex
	osCached *windowsOS
)

// readWindowsOS asks Windows for its name and version once and remembers
// the answer (it only changes with an upgrade, which restarts the agent).
func readWindowsOS() windowsOS {
	osMu.Lock()
	defer osMu.Unlock()

	if osCached != nil {
		return *osCached
	}

	out, err := powershellOutput(context.Background(),
		"$o = Get-CimInstance Win32_OperatingSystem; "+
			"[PSCustomObject]@{caption=[string]$o.Caption; version=[string]$o.Version; build=[string]$o.BuildNumber} | ConvertTo-Json -Compress")

	var info windowsOS
	if err == nil && json.Unmarshal([]byte(out), &info) == nil {
		osCached = &info // a failed lookup is tried again next time
	}
	return info
}

func hostOSName() string {
	return strings.TrimSpace(strings.TrimPrefix(readWindowsOS().Caption, "Microsoft "))
}

func hostKernel() string { return readWindowsOS().Version }

func hostUptimeSeconds() int64 {
	milliseconds, _, _ := procGetTickCount64.Call()
	return int64(milliseconds / 1000)
}

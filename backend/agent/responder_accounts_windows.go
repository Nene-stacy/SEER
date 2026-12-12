//go:build windows

package main

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// setPlatformDefaults points the helper at the Windows tools it uses.
func (r *Responder) setPlatformDefaults() {
	r.Gateways = func() []net.IP {
		out, _ := r.Run.Run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
			"(Get-NetRoute -DestinationPrefix '0.0.0.0/0','::/0' -ErrorAction SilentlyContinue).NextHop")
		return parseIPLines(out)
	}
	r.DNSServers = func() []net.IP {
		out, _ := r.Run.Run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
			"(Get-DnsClientServerAddress -ErrorAction SilentlyContinue).ServerAddresses")
		return parseIPLines(out)
	}
	r.Kill = func(pid int) error {
		_, err := r.Run.Run("taskkill", "/PID", strconv.Itoa(pid), "/F")
		return err
	}

	// Endpoint actions (responder_endpoint.go).
	r.Windows = true
	r.SystemRoot = os.Getenv("SystemRoot")
	if r.SystemRoot == "" {
		r.SystemRoot = `C:\Windows`
	}
	r.TasksDir = filepath.Join(r.SystemRoot, "System32", "Tasks")
	r.ProcessExecutable = winProcessExecutable
	r.ProcessList = winProcessList
	r.ForceKill = winTerminate
	r.Registry = winRegistry{}

	// Windows' own folder is off limits except its Temp folder, where
	// malware is often dropped. Security software is off limits wherever
	// it is installed.
	r.ProtectedDirs = []string{r.SystemRoot}
	r.AllowedDirs = []string{filepath.Join(r.SystemRoot, "Temp")}
	for _, base := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramData")} {
		if base != "" {
			r.ProtectedDirs = append(r.ProtectedDirs,
				filepath.Join(base, "Windows Defender"),
				filepath.Join(base, "Microsoft", "Windows Defender"),
				filepath.Join(base, "Windows Defender Advanced Threat Protection"))
		}
	}
}

// The helper's account and session actions, on Windows.
func (r *Responder) restoreAccount(user, previous string) error {
	return r.winRestoreAccount(user, previous)
}

func (r *Responder) lockAccount(command commandPayload, user string, seconds int64, now time.Time) CommandResult {
	return r.winLockAccount(command, user, seconds, now)
}

func (r *Responder) unlockAccount(command commandPayload, user, reason string) CommandResult {
	return r.winUnlockAccount(command, user, reason)
}

func (r *Responder) endSession(command commandPayload, user, tty string, pid int) CommandResult {
	return r.winEndSession(command, user, tty, pid)
}

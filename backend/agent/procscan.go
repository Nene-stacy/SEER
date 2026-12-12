package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// ProcInfo is the program that owns a socket.
type ProcInfo struct {
	PID     int
	Name    string
	Exe     string
	Cmdline string
	UID     int
	// The owning account by name, when the platform gives it directly
	// (Windows: "CORP\\bob"). Linux leaves it empty and uses UID.
	User string
	// The program file's SHA-256, when the platform computes it (Windows),
	// so SEER can recognise known malware by its fingerprint.
	SHA256 string
}

var (
	redactFlag  = regexp.MustCompile(`(?i)(--?(?:password|passwd|pass|pwd|token|secret|api[-_]?key|auth)[= ])\S+`)
	redactPair  = regexp.MustCompile(`(?i)(\b(?:password|passwd|pwd|token|secret|api[-_]?key|authorization)\s*[=:]\s*)\S+`)
	redactBear  = regexp.MustCompile(`(?i)(bearer\s+)\S+`)
	redactCreds = regexp.MustCompile(`(://[^/\s:@]+:)[^/\s@]+@`)
)

// redactCommandLine removes secrets that commonly appear on command
// lines (passwords, tokens, credentials in URLs) before they leave the
// server, and shortens very long lines.
func redactCommandLine(line string) string {
	line = redactBear.ReplaceAllString(line, "${1}***")
	line = redactFlag.ReplaceAllString(line, "${1}***")
	line = redactPair.ReplaceAllString(line, "${1}***")
	line = redactCreds.ReplaceAllString(line, "${1}***@")

	if len(line) > 300 {
		line = line[:300] + "..."
	}

	return line
}

// Attributor finds which program owns each socket. Seeing other users'
// programs needs extra rights (see the installer's process attribution
// option); without them it still reports the owning user.
type Attributor struct {
	procDir string

	mu    sync.Mutex
	cache map[uint64]ProcInfo
}

func NewAttributor() *Attributor {
	return &Attributor{procDir: "/proc", cache: map[uint64]ProcInfo{}}
}

// Lookup returns the owners of the wanted socket inodes. complete is
// false when some programs could not be inspected, so a missing owner
// may simply be invisible rather than absent.
func (a *Attributor) Lookup(wanted map[uint64]bool) (found map[uint64]ProcInfo, complete bool) {
	a.mu.Lock()
	defer a.mu.Unlock()

	found = map[uint64]ProcInfo{}
	missing := map[uint64]bool{}

	for inode := range wanted {
		if info, ok := a.cache[inode]; ok {
			found[inode] = info
		} else {
			missing[inode] = true
		}
	}

	complete = true

	if len(missing) == 0 {
		return found, true
	}

	entries, err := os.ReadDir(a.procDir)
	if err != nil {
		return found, false
	}

	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}

		fdDir := filepath.Join(a.procDir, entry.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			if os.IsPermission(err) {
				complete = false
			}
			continue
		}

		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil || !strings.HasPrefix(target, "socket:[") {
				continue
			}

			inode, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]"), 10, 64)
			if err != nil || !missing[inode] {
				continue
			}

			info := a.describe(pid)
			a.cache[inode] = info
			found[inode] = info
			delete(missing, inode)
		}

		if len(missing) == 0 {
			break
		}
	}

	// Anything still unmatched could not be inspected (or is gone).
	if len(missing) > 0 {
		complete = false
	}

	return found, complete
}

func (a *Attributor) describe(pid int) ProcInfo {
	base := filepath.Join(a.procDir, strconv.Itoa(pid))
	info := ProcInfo{PID: pid}

	if raw, err := os.ReadFile(filepath.Join(base, "comm")); err == nil {
		info.Name = strings.TrimSpace(string(raw))
	}

	if exe, err := os.Readlink(filepath.Join(base, "exe")); err == nil {
		info.Exe = strings.TrimSuffix(exe, " (deleted)")
		// A program running from a file that was deleted is a classic
		// malware trick; keep that visible.
		if strings.HasSuffix(exe, " (deleted)") {
			info.Exe = exe
		}
	}

	if raw, err := os.ReadFile(filepath.Join(base, "cmdline")); err == nil {
		info.Cmdline = redactCommandLine(strings.TrimSpace(strings.ReplaceAll(string(raw), "\x00", " ")))
	}

	return info
}

// Forget drops cache entries for sockets that no longer exist.
func (a *Attributor) Forget(alive map[uint64]bool) {
	a.mu.Lock()
	defer a.mu.Unlock()

	for inode := range a.cache {
		if !alive[inode] {
			delete(a.cache, inode)
		}
	}
}

var (
	userMu    sync.Mutex
	userCache map[int]string
)

// userName maps a numeric user ID to a name using /etc/passwd.
func userName(uid int) string {
	// A negative ID means "not known" (Windows sockets carry no user ID).
	if uid < 0 {
		return ""
	}

	userMu.Lock()
	defer userMu.Unlock()

	if userCache == nil {
		userCache = map[int]string{}

		if raw, err := os.ReadFile("/etc/passwd"); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				fields := strings.Split(line, ":")
				if len(fields) > 2 {
					if id, err := strconv.Atoi(fields[2]); err == nil {
						if _, seen := userCache[id]; !seen {
							userCache[id] = fields[0]
						}
					}
				}
			}
		}
	}

	if name, ok := userCache[uid]; ok {
		return name
	}

	return strconv.Itoa(uid)
}

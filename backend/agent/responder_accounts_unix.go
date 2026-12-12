//go:build !windows

package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// setPlatformDefaults points the helper at the Linux files and tools it
// uses. Tests replace every one of these with fakes.
func (r *Responder) setPlatformDefaults() {
	r.PasswdPath, r.ShadowPath, r.GroupPath = "/etc/passwd", "/etc/shadow", "/etc/group"
	r.UtmpPath, r.ResolvPath, r.ProcDir = "/var/run/utmp", "/etc/resolv.conf", "/proc"

	r.Gateways = func() []net.IP {
		content, _ := os.ReadFile("/proc/net/route")
		var ips []net.IP
		for gateway := range parseGateways(string(content)) {
			ips = append(ips, net.ParseIP(gateway))
		}
		return ips
	}

	// Read at call time, so a test that changes ResolvPath is honoured.
	r.DNSServers = func() []net.IP {
		content, err := os.ReadFile(r.ResolvPath)
		if err != nil {
			return nil
		}
		var ips []net.IP
		for _, line := range strings.Split(string(content), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[0] == "nameserver" {
				if ip := net.ParseIP(fields[1]); ip != nil {
					ips = append(ips, ip)
				}
			}
		}
		return ips
	}

	r.Kill = func(pid int) error { _, err := r.Run.Run("kill", "-TERM", strconv.Itoa(pid)); return err }

	// Endpoint actions. Read at call time, so a test that changes ProcDir is
	// honoured. /proc/<pid>/exe still opens when the program deleted its own
	// file, which malware often does.
	r.ProcessExecutable = func(pid int) (string, string, error) {
		link := filepath.Join(r.ProcDir, strconv.Itoa(pid), "exe")
		target, err := os.Readlink(link)
		if err != nil {
			return "", "", err
		}
		return target, link, nil
	}
	r.ProcessList = func() []int {
		entries, _ := os.ReadDir(r.ProcDir)
		var pids []int
		for _, entry := range entries {
			if pid, err := strconv.Atoi(entry.Name()); err == nil {
				pids = append(pids, pid)
			}
		}
		return pids
	}
	// A program being contained is not asked politely to stop.
	r.ForceKill = func(pid int) error { _, err := r.Run.Run("kill", "-KILL", strconv.Itoa(pid)); return err }

	r.ProtectedDirs = []string{
		"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64", "/usr/libexec",
		"/lib", "/lib64", "/boot", "/proc", "/sys", "/dev",
	}
	r.ProtectedFiles = []string{
		"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers", "/etc/fstab",
		"/etc/hosts", "/etc/resolv.conf", "/etc/ssh/sshd_config", "/etc/pam.conf",
	}
}

// restoreAccount undoes a lock SEER made, putting back the account's
// original expiry date.
func (r *Responder) restoreAccount(user, previous string) error {
	_, err := r.Run.Run("usermod", "-U", "-e", previous, user)
	return err
}

// ---- accounts ---------------------------------------------------------

// Account names are checked against a strict pattern before they are passed to
// usermod, so a crafted name can never be read as a command-line option.
var accountName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.$-]{0,31}$`)

func (r *Responder) lookupAccount(user string) (Account, bool) {
	content, err := os.ReadFile(r.PasswdPath)
	if err != nil {
		return Account{}, false
	}
	for _, account := range parsePasswd(string(content)) {
		if account.Name == user {
			return account, true
		}
	}
	return Account{}, false
}

// shadowExpiry returns the account expiry field of /etc/shadow.
func (r *Responder) shadowExpiry(user string) string {
	content, err := os.ReadFile(r.ShadowPath)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(content), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) > 7 && fields[0] == user {
			return fields[7]
		}
	}
	return ""
}

// lockAccount disables a user's logins for a limited time. It refuses root,
// system accounts and anything on the protected list, because locking those
// could take the server out of the owner's hands.
func (r *Responder) lockAccount(command commandPayload, user string, seconds int64, now time.Time) CommandResult {
	if !accountName.MatchString(user) {
		return refused("%q is not a valid account name", user)
	}

	account, found := r.lookupAccount(user)
	switch {
	case !found:
		return refused("there is no account %q", user)
	case account.UID < r.Config.MinUserID:
		return refused("will not lock %s: user ID %d is below %d (system and root accounts are never locked)", user, account.UID, r.Config.MinUserID)
	}

	for _, protected := range r.Config.ProtectedUsers {
		if protected == user {
			return refused("will not lock %s: it is on this server's protected list", user)
		}
	}

	if command.DryRun {
		return CommandResult{Outcome: "ok", Message: fmt.Sprintf("practice mode: would lock %s for %s", user, humanDuration(seconds))}
	}

	// Remember the account's original expiry date so unlocking puts it back
	// exactly as it was. If we already hold a lock, keep the first value (the
	// current one is our own "expired" marker, not the real original).
	entry, already := r.journal.Locks[user]
	previous := entry.PrevExpire
	if !already {
		previous = r.shadowExpiry(user)
	}

	// -L stops password logins; expiring the account also stops SSH key logins.
	if out, err := r.Run.Run("usermod", "-L", "-e", "1", user); err != nil {
		return CommandResult{Outcome: "failed", Message: "could not lock the account: " + out}
	}

	until := now.Add(time.Duration(seconds) * time.Second)
	r.journal.Locks[user] = lockEntry{PrevExpire: previous, Until: until.Unix(), Command: command.ID}

	return CommandResult{
		Outcome: "ok",
		Message: fmt.Sprintf("account %s locked for %s", user, humanDuration(seconds)),
		Details: map[string]any{"user": user, "until": until.UTC().Format(time.RFC3339)},
	}
}

// unlockAccount reverses a lock that SEER made. It refuses accounts that SEER
// did not lock itself, so it can never re-enable an account an administrator
// disabled on purpose.
func (r *Responder) unlockAccount(command commandPayload, user, reason string) CommandResult {
	if !accountName.MatchString(user) {
		return refused("%q is not a valid account name", user)
	}

	entry, ours := r.journal.Locks[user]
	if !ours {
		return refused("%s was not locked by SEER, so SEER will not unlock it", user)
	}

	if command.DryRun {
		return CommandResult{Outcome: "ok", Message: "practice mode: would unlock " + user}
	}

	if out, err := r.Run.Run("usermod", "-U", "-e", entry.PrevExpire, user); err != nil {
		return CommandResult{Outcome: "failed", Message: "could not unlock the account: " + out}
	}

	delete(r.journal.Locks, user)
	return CommandResult{Outcome: "ok", Message: fmt.Sprintf("account %s unlocked (%s)", user, reason)}
}

// ---- sessions ---------------------------------------------------------

// Only ordinary terminal names are accepted (pts/3, tty1). Anything else is
// refused before it gets near a process signal.
var ttyName = regexp.MustCompile(`^(pts/\d{1,6}|tty\d{1,3})$`)

// endSession logs a user out by killing their login session. Before it sends
// any signal it proves three things: the login record matches the user, the
// terminal and the process id; and the process really is a login service
// (sshd or login). This stops a stale or forged record from making us kill
// an unrelated program that reused the process id.
func (r *Responder) endSession(command commandPayload, user, tty string, pid int) CommandResult {
	if !accountName.MatchString(user) || !ttyName.MatchString(tty) || pid <= 1 {
		return refused("the session description is not valid")
	}

	content, err := os.ReadFile(r.UtmpPath)
	if err != nil {
		return CommandResult{Outcome: "failed", Message: "cannot read the login records"}
	}

	live := false
	for _, session := range parseUtmp(content) {
		if session.User == user && session.TTY == tty && session.PID == pid {
			live = true
		}
	}
	if !live {
		return CommandResult{Outcome: "ok", Message: fmt.Sprintf("%s is no longer logged in on %s: nothing to end", user, tty)}
	}

	// The record can be stale; the process must still be a login service.
	comm, err := os.ReadFile(filepath.Join(r.ProcDir, strconv.Itoa(pid), "comm"))
	name := strings.TrimSpace(string(comm))
	if err != nil || !(strings.HasPrefix(name, "sshd") || name == "login") {
		return refused("process %d is not a login session (%q), so SEER will not signal it", pid, name)
	}

	if command.DryRun {
		return CommandResult{Outcome: "ok", Message: fmt.Sprintf("practice mode: would end %s's session on %s", user, tty)}
	}

	// First stop whatever the user has running on that terminal, then the
	// session process itself. Errors from pkill are ignored on purpose: it
	// exits non-zero when nothing matched, which is fine here.
	_, _ = r.Run.Run("pkill", "-KILL", "-t", tty, "-u", user)

	if err := r.Kill(pid); err != nil {
		return CommandResult{Outcome: "failed", Message: "could not end the session: " + err.Error()}
	}

	return CommandResult{Outcome: "ok", Message: fmt.Sprintf("ended %s's session on %s", user, tty), Details: map[string]any{"user": user, "tty": tty}}
}

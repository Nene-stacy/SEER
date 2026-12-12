package main

// Windows response actions. This file has no build tag on purpose: the
// logic is plain Go driven through the Runner interface, so it is unit
// tested on any machine with a fake runner. responder_accounts_windows.go
// wires these into the helper on Windows.

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// parseIPLines keeps the real addresses from a list, one per line. A
// next hop of 0.0.0.0 or :: means "on-link", not a gateway.
func parseIPLines(output string) []net.IP {
	var ips []net.IP
	for _, line := range strings.Split(output, "\n") {
		ip := net.ParseIP(strings.TrimSpace(line))
		if ip != nil && !ip.IsUnspecified() {
			ips = append(ips, ip)
		}
	}
	return ips
}

// ---- accounts ---------------------------------------------------------

// Windows account names may contain more characters than this, but SEER
// only acts on names that match a strict pattern: no spaces, quotes,
// slashes or brackets, so a name can never be read as part of a command.
// Local account names are at most 20 characters.
var windowsAccountName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.$-]{0,19}$`)

// Accounts Windows creates itself. They are refused by name as well as by
// RID, in case a machine was set up unusually.
var builtinAccounts = map[string]bool{
	"administrator": true, "guest": true, "defaultaccount": true,
	"wdagutilityaccount": true, "krbtgt": true, "system": true,
}

type localAccount struct {
	SID     string
	RID     int
	Enabled bool
}

// parseLocalAccount reads the "SID|Enabled" line produced in lookup.
func parseLocalAccount(output string) (localAccount, bool) {
	line := lastLine(output)
	sid, enabled, ok := strings.Cut(line, "|")
	if !ok || !strings.HasPrefix(sid, "S-1-") {
		return localAccount{}, false
	}

	parts := strings.Split(sid, "-")
	rid, err := strconv.Atoi(parts[len(parts)-1])
	if err != nil {
		return localAccount{}, false
	}

	return localAccount{SID: sid, RID: rid, Enabled: strings.EqualFold(strings.TrimSpace(enabled), "true")}, true
}

func (r *Responder) lookupLocalAccount(user string) (localAccount, bool) {
	// The name has already matched windowsAccountName, so it cannot contain
	// a quote and cannot break out of the single-quoted string.
	out, err := r.Run.Run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"$u = Get-LocalUser -Name '"+user+"' -ErrorAction Stop; \"$($u.SID.Value)|$($u.Enabled)\"")
	if err != nil {
		return localAccount{}, false
	}
	return parseLocalAccount(out)
}

// restoreAccount undoes a lock SEER made. An account that was already
// disabled before SEER locked it stays disabled, so SEER can never switch
// on an account an administrator turned off.
func (r *Responder) winRestoreAccount(user, previous string) error {
	if previous != "enabled" {
		return nil
	}
	out, err := r.Run.Run("net", "user", user, "/active:yes")
	if err != nil {
		return fmt.Errorf("%s", out)
	}
	return nil
}

// lockAccount disables a local account for a limited time.
func (r *Responder) winLockAccount(command commandPayload, user string, seconds int64, now time.Time) CommandResult {
	if !windowsAccountName.MatchString(user) {
		return refused("%q is not a valid account name", user)
	}
	if builtinAccounts[strings.ToLower(user)] {
		return refused("will not lock %s: it is a built-in Windows account", user)
	}

	account, found := r.lookupLocalAccount(user)
	switch {
	case !found:
		return refused("there is no local account %q on this machine (domain accounts are managed in Active Directory)", user)
	case account.RID < r.Config.MinUserID:
		return refused("will not lock %s: RID %d is below %d (built-in accounts are never locked)", user, account.RID, r.Config.MinUserID)
	}

	for _, protected := range r.Config.ProtectedUsers {
		if strings.EqualFold(protected, user) {
			return refused("will not lock %s: it is on this machine's protected list", user)
		}
	}

	if command.DryRun {
		return CommandResult{Outcome: "ok", Message: fmt.Sprintf("practice mode: would lock %s for %s", user, humanDuration(seconds))}
	}

	// Remember whether the account was on before, so unlocking puts it back
	// exactly as it was. A second lock keeps the first remembered value.
	entry, already := r.journal.Locks[user]
	previous := entry.PrevExpire
	if !already {
		previous = "disabled"
		if account.Enabled {
			previous = "enabled"
		}
	}

	if out, err := r.Run.Run("net", "user", user, "/active:no"); err != nil {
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

// unlockAccount reverses a lock that SEER made, and only those.
func (r *Responder) winUnlockAccount(command commandPayload, user, reason string) CommandResult {
	if !windowsAccountName.MatchString(user) {
		return refused("%q is not a valid account name", user)
	}

	entry, ours := r.journal.Locks[user]
	if !ours {
		return refused("%s was not locked by SEER, so SEER will not unlock it", user)
	}

	if command.DryRun {
		return CommandResult{Outcome: "ok", Message: "practice mode: would unlock " + user}
	}

	if err := r.winRestoreAccount(user, entry.PrevExpire); err != nil {
		return CommandResult{Outcome: "failed", Message: "could not unlock the account: " + err.Error()}
	}

	delete(r.journal.Locks, user)
	return CommandResult{Outcome: "ok", Message: fmt.Sprintf("account %s unlocked (%s)", user, reason)}
}

// ---- sessions ---------------------------------------------------------

type windowsSession struct {
	User string
	ID   int
}

// parseQueryUser reads the output of `query user`:
//
//	 USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME
//	>alice                 console             1  Active      none   12/12/2026 9:00
//	 bob                   rdp-tcp#2           2  Active          .  12/12/2026 10:00
//	 carol                                     3  Disc            5  12/12/2026 8:00
//
// A disconnected session has no session name, so the ID is found as the
// first number after the user name rather than by column position. The
// header is skipped because its first word is never followed by a number.
func parseQueryUser(output string) []windowsSession {
	var sessions []windowsSession
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(strings.TrimPrefix(strings.TrimSpace(line), ">"))
		if len(fields) < 2 {
			continue
		}
		for _, field := range fields[1:] {
			if id, err := strconv.Atoi(field); err == nil {
				sessions = append(sessions, windowsSession{User: fields[0], ID: id})
				break
			}
		}
	}
	return sessions
}

var sessionID = regexp.MustCompile(`^\d{1,5}$`)

// endSession signs a user out of this machine. Windows has no terminal
// names, so "tty" may carry one session ID to end only that session; when
// it is empty, every session of that user is ended. The list of sessions is
// read from Windows at the moment of acting, so a stale or forged ID can
// only ever end a session that really belongs to that user.
func (r *Responder) winEndSession(command commandPayload, user, tty string, pid int) CommandResult {
	if !windowsAccountName.MatchString(user) || (tty != "" && !sessionID.MatchString(tty)) {
		return refused("the session description is not valid")
	}

	out, err := r.Run.Run("query", "user")
	// `query user` exits non-zero when nobody is signed in.
	sessions := parseQueryUser(out)
	if err != nil && len(sessions) == 0 {
		return CommandResult{Outcome: "ok", Message: fmt.Sprintf("%s is not signed in: nothing to end", user)}
	}

	var targets []int
	for _, session := range sessions {
		// query user cuts long names, so compare what it shows.
		shown := session.User
		if !strings.EqualFold(shown, user) && !(len(shown) >= 20 && strings.HasPrefix(strings.ToLower(user), strings.ToLower(shown))) {
			continue
		}
		if tty != "" && strconv.Itoa(session.ID) != tty {
			continue
		}
		targets = append(targets, session.ID)
	}

	if len(targets) == 0 {
		return CommandResult{Outcome: "ok", Message: fmt.Sprintf("%s has no matching session: nothing to end", user)}
	}

	if command.DryRun {
		return CommandResult{Outcome: "ok", Message: fmt.Sprintf("practice mode: would sign %s out of %d session(s)", user, len(targets))}
	}

	for _, id := range targets {
		if out, err := r.Run.Run("logoff", strconv.Itoa(id)); err != nil {
			return CommandResult{Outcome: "failed", Message: "could not end the session: " + out}
		}
	}

	return CommandResult{
		Outcome: "ok",
		Message: fmt.Sprintf("signed %s out of %d session(s)", user, len(targets)),
		Details: map[string]any{"user": user, "sessions": targets},
	}
}

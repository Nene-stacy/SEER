package main

import (
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// winRunner plays Windows: each command line gets a canned answer, and
// every call is recorded so tests can check exactly what would have run.
type winRunner struct {
	answers map[string]winAnswer
	calls   []string
}

type winAnswer struct {
	out string
	err error
}

func (w *winRunner) Run(name string, args ...string) (string, error) {
	line := strings.TrimSpace(name + " " + strings.Join(args, " "))
	w.calls = append(w.calls, line)
	for prefix, answer := range w.answers {
		if strings.HasPrefix(line, prefix) || strings.Contains(line, prefix) {
			return answer.out, answer.err
		}
	}
	return "", nil
}

func (w *winRunner) ran(fragment string) bool {
	for _, call := range w.calls {
		if strings.Contains(call, fragment) {
			return true
		}
	}
	return false
}

func newWinResponder(t *testing.T, run *winRunner) *Responder {
	return &Responder{
		Config: &ResponderConfig{
			MinUserID: 1000, MaxBlocks: 100, ProtectedUsers: []string{"itadmin"},
			Journal: filepath.Join(t.TempDir(), "journal.json"),
		},
		Run: run, Now: time.Now, journal: newJournal(),
	}
}

var exitOne = errors.New("exit status 1")

// ---- firewall ----------------------------------------------------------

func TestNetshBlockAddsBothDirectionsWithSEERsOwnRuleNames(t *testing.T) {
	run := &winRunner{answers: map[string]winAnswer{
		"Get-NetFirewallProfile": {out: "3"},
		"delete rule":            {out: "No rules match the specified criteria.", err: exitOne},
	}}
	firewall := &netshFirewall{run: run}

	if err := firewall.Block(net.ParseIP("203.0.113.9")); err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{
		"netsh advfirewall firewall add rule name=SEER-BLOCK-203.0.113.9 dir=in action=block remoteip=203.0.113.9 enable=yes profile=any",
		"netsh advfirewall firewall add rule name=SEER-BLOCK-OUT-203.0.113.9 dir=out action=block remoteip=203.0.113.9 enable=yes profile=any",
	} {
		if !run.ran(want) {
			t.Fatalf("missing %q in %v", want, run.calls)
		}
	}
}

func TestNetshRefusesToPretendWhenTheFirewallIsOff(t *testing.T) {
	run := &winRunner{answers: map[string]winAnswer{"Get-NetFirewallProfile": {out: "0"}}}
	err := (&netshFirewall{run: run}).Block(net.ParseIP("203.0.113.9"))

	if err == nil || !strings.Contains(err.Error(), "turned off") {
		t.Fatalf("a block with every profile off must fail honestly, got %v", err)
	}
	if run.ran("add rule") {
		t.Fatal("no rule should be added when it would have no effect")
	}
}

func TestNetshNeverLeavesHalfABlock(t *testing.T) {
	run := &winRunner{answers: map[string]winAnswer{
		"Get-NetFirewallProfile": {out: "1"},
		"dir=out":                {out: "The requested operation requires elevation.", err: exitOne},
	}}
	if err := (&netshFirewall{run: run}).Block(net.ParseIP("203.0.113.9")); err == nil {
		t.Fatal("expected the outbound failure to be reported")
	}
	last := run.calls[len(run.calls)-1]
	if !strings.Contains(last, "delete rule name=SEER-BLOCK-203.0.113.9") {
		t.Fatalf("the inbound rule should be rolled back, last call was %q", last)
	}
}

func TestNetshUnblockAcceptsAlreadyGone(t *testing.T) {
	run := &winRunner{answers: map[string]winAnswer{"delete rule": {out: "No rules match the specified criteria.", err: exitOne}}}
	if err := (&netshFirewall{run: run}).Unblock(net.ParseIP("2001:db8::7")); err != nil {
		t.Fatalf("a rule that is already gone is the goal, not an error: %v", err)
	}
}

// ---- accounts ------------------------------------------------------------

func TestParseLocalAccount(t *testing.T) {
	account, ok := parseLocalAccount("S-1-5-21-1004336348-1177238915-682003330-1001|True\r\n")
	if !ok || account.RID != 1001 || !account.Enabled {
		t.Fatalf("parsed %+v ok=%v", account, ok)
	}
	if _, ok := parseLocalAccount("Get-LocalUser : User bob was not found."); ok {
		t.Fatal("an error message must not parse as an account")
	}
}

func lockCommand(dryRun bool) commandPayload {
	return commandPayload{ID: "cmd-1", Action: "lock_account", DryRun: dryRun}
}

func TestLockDisablesTheAccountAndRemembersItWasOn(t *testing.T) {
	run := &winRunner{answers: map[string]winAnswer{"Get-LocalUser": {out: "S-1-5-21-1-2-3-1001|True"}}}
	r := newWinResponder(t, run)

	result := r.winLockAccount(lockCommand(false), "alice", 3600, time.Now())
	if result.Outcome != "ok" || !run.ran("net user alice /active:no") {
		t.Fatalf("lock failed: %+v calls=%v", result, run.calls)
	}
	if r.journal.Locks["alice"].PrevExpire != "enabled" {
		t.Fatalf("previous state not remembered: %+v", r.journal.Locks["alice"])
	}

	result = r.winUnlockAccount(commandPayload{ID: "cmd-2"}, "alice", "test")
	if result.Outcome != "ok" || !run.ran("net user alice /active:yes") {
		t.Fatalf("unlock failed: %+v", result)
	}
}

func TestUnlockNeverEnablesAnAccountThatWasAlreadyOff(t *testing.T) {
	run := &winRunner{answers: map[string]winAnswer{"Get-LocalUser": {out: "S-1-5-21-1-2-3-1002|False"}}}
	r := newWinResponder(t, run)

	r.winLockAccount(lockCommand(false), "olduser", 3600, time.Now())
	r.winUnlockAccount(commandPayload{ID: "cmd-2"}, "olduser", "test")

	if run.ran("/active:yes") {
		t.Fatal("an administrator disabled this account; SEER must not switch it back on")
	}
}

func TestLockRefusals(t *testing.T) {
	cases := map[string]struct {
		user, account string
	}{
		"built-in by name":  {"Administrator", "S-1-5-21-1-2-3-500|True"},
		"built-in by RID":   {"renamedadmin", "S-1-5-21-1-2-3-500|True"},
		"protected list":    {"ITAdmin", "S-1-5-21-1-2-3-1005|True"},
		"not a local user":  {"domainbob", ""},
		"injection attempt": {"bob'; Remove-Item C:\\ -Recurse; '", ""},
		"name with a space": {"bob smith", ""},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			answers := map[string]winAnswer{}
			if tc.account != "" {
				answers["Get-LocalUser"] = winAnswer{out: tc.account}
			} else {
				answers["Get-LocalUser"] = winAnswer{out: "User not found", err: exitOne}
			}
			run := &winRunner{answers: answers}

			result := newWinResponder(t, run).winLockAccount(lockCommand(false), tc.user, 3600, time.Now())
			if result.Outcome != "refused" {
				t.Fatalf("want refused, got %+v", result)
			}
			if run.ran("/active:no") {
				t.Fatal("a refused lock must not touch the account")
			}
		})
	}
}

func TestInjectionNeverReachesPowerShell(t *testing.T) {
	run := &winRunner{}
	newWinResponder(t, run).winLockAccount(lockCommand(false), "x' ; calc ; '", 60, time.Now())
	if len(run.calls) != 0 {
		t.Fatalf("an invalid name must be refused before any command runs: %v", run.calls)
	}
}

func TestPracticeModeChecksEverythingButChangesNothing(t *testing.T) {
	run := &winRunner{answers: map[string]winAnswer{"Get-LocalUser": {out: "S-1-5-21-1-2-3-1001|True"}}}
	result := newWinResponder(t, run).winLockAccount(lockCommand(true), "alice", 3600, time.Now())

	if result.Outcome != "ok" || !strings.Contains(result.Message, "practice mode") {
		t.Fatalf("got %+v", result)
	}
	if run.ran("/active:no") {
		t.Fatal("practice mode must not lock anyone")
	}
}

func TestUnlockRefusesLocksSEERDidNotMake(t *testing.T) {
	run := &winRunner{}
	result := newWinResponder(t, run).winUnlockAccount(commandPayload{ID: "c"}, "bob", "test")
	if result.Outcome != "refused" || run.ran("/active:yes") {
		t.Fatalf("got %+v calls=%v", result, run.calls)
	}
}

// ---- sessions -----------------------------------------------------------

const queryUserOutput = ` USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME
>alice                 console             1  Active      none   12/12/2026 9:00 AM
 mallory               rdp-tcp#2           2  Active          .  12/12/2026 10:00 AM
 mallory                                   4  Disc            5  12/12/2026 8:00 AM
`

func TestParseQueryUser(t *testing.T) {
	sessions := parseQueryUser(queryUserOutput)
	want := []windowsSession{{"alice", 1}, {"mallory", 2}, {"mallory", 4}}
	if len(sessions) != len(want) {
		t.Fatalf("got %+v", sessions)
	}
	for i := range want {
		if sessions[i] != want[i] {
			t.Fatalf("session %d = %+v, want %+v", i, sessions[i], want[i])
		}
	}
}

func TestEndSessionSignsOutOnlyThatUser(t *testing.T) {
	run := &winRunner{answers: map[string]winAnswer{"query user": {out: queryUserOutput}}}
	result := newWinResponder(t, run).winEndSession(commandPayload{ID: "c"}, "mallory", "", 0)

	if result.Outcome != "ok" || !run.ran("logoff 2") || !run.ran("logoff 4") {
		t.Fatalf("got %+v calls=%v", result, run.calls)
	}
	if run.ran("logoff 1") {
		t.Fatal("alice's session must not be touched")
	}
}

func TestEndSessionCanTargetOneSession(t *testing.T) {
	run := &winRunner{answers: map[string]winAnswer{"query user": {out: queryUserOutput}}}
	newWinResponder(t, run).winEndSession(commandPayload{ID: "c"}, "mallory", "4", 0)

	if !run.ran("logoff 4") || run.ran("logoff 2") {
		t.Fatalf("only session 4 should end: %v", run.calls)
	}
}

func TestEndSessionWhenNobodyIsSignedIn(t *testing.T) {
	run := &winRunner{answers: map[string]winAnswer{"query user": {out: "No User exists for *", err: exitOne}}}
	result := newWinResponder(t, run).winEndSession(commandPayload{ID: "c"}, "mallory", "", 0)

	if result.Outcome != "ok" || run.ran("logoff") {
		t.Fatalf("got %+v calls=%v", result, run.calls)
	}
}

func TestEndSessionRefusesBadSessionIDs(t *testing.T) {
	run := &winRunner{}
	result := newWinResponder(t, run).winEndSession(commandPayload{ID: "c"}, "mallory", "1 & shutdown /s", 0)
	if result.Outcome != "refused" || len(run.calls) != 0 {
		t.Fatalf("got %+v calls=%v", result, run.calls)
	}
}

func TestParseIPLinesSkipsOnLinkRoutes(t *testing.T) {
	ips := parseIPLines("192.168.1.1\r\n0.0.0.0\r\n::\r\nfe80::1\r\n")
	if len(ips) != 2 || ips[0].String() != "192.168.1.1" || ips[1].String() != "fe80::1" {
		t.Fatalf("got %v", ips)
	}
}

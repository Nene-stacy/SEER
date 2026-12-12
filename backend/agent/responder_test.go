//go:build !windows

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- test doubles -------------------------------------------------

type fakeRunner struct {
	mu    sync.Mutex
	calls []string
	fail  map[string]string // substring of a call -> error output
}

func (f *fakeRunner) Run(name string, args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	call := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, call)

	for fragment, output := range f.fail {
		if strings.Contains(call, fragment) {
			return output, fmt.Errorf("failed")
		}
	}
	return "", nil
}

func (f *fakeRunner) count(fragment string) int {
	f.mu.Lock()
	defer f.mu.Unlock()

	total := 0
	for _, call := range f.calls {
		if strings.Contains(call, fragment) {
			total++
		}
	}
	return total
}

type fakeFirewall struct {
	blocked map[string]bool
	calls   int
	failOn  string
}

func newFakeFirewall() *fakeFirewall { return &fakeFirewall{blocked: map[string]bool{}} }

func (f *fakeFirewall) Name() string { return "fake" }
func (f *fakeFirewall) Block(ip net.IP) error {
	f.calls++
	if f.failOn == ip.String() {
		return fmt.Errorf("boom")
	}
	f.blocked[ip.String()] = true
	return nil
}
func (f *fakeFirewall) Unblock(ip net.IP) error {
	f.calls++
	delete(f.blocked, ip.String())
	return nil
}
func (f *fakeFirewall) Reset() error { f.blocked = map[string]bool{}; return nil }

type responderRig struct {
	t         *testing.T
	dir       string
	private   ed25519.PrivateKey
	responder *Responder
	firewall  *fakeFirewall
	run       *fakeRunner
	now       time.Time
	killed    []int
}

func newRig(t *testing.T) *responderRig {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)

	dir := t.TempDir()
	rig := &responderRig{t: t, dir: dir, private: private, firewall: newFakeFirewall(), run: &fakeRunner{},
		now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)}

	cfg := &ResponderConfig{
		PublicKey: base64.StdEncoding.EncodeToString(public), Device: "skdevice1234",
		ServerURL: "https://seer.example.com", Journal: filepath.Join(dir, "state", "journal.json"),
		MinUserID: 1000, MaxBlocks: 3, Protected: []string{"203.0.113.0/24", "198.51.100.9"},
		ProtectedUsers: []string{"ceo"},
	}

	responder, err := NewResponder(cfg, rig.firewall, rig.run)
	must(t, err)

	responder.Now = func() time.Time { return rig.now }
	responder.PasswdPath = filepath.Join(dir, "passwd")
	responder.ShadowPath = filepath.Join(dir, "shadow")
	responder.UtmpPath = filepath.Join(dir, "utmp")
	responder.ResolvPath = filepath.Join(dir, "resolv.conf")
	responder.ProcDir = filepath.Join(dir, "proc")
	responder.LocalAddrs = func() []net.IP { return []net.IP{net.ParseIP("10.0.0.5")} }
	responder.Gateways = func() []net.IP { return []net.IP{net.ParseIP("10.0.0.1")} }
	responder.ServerIPs = func() []net.IP { return []net.IP{net.ParseIP("192.0.2.200")} }
	responder.Kill = func(pid int) error { rig.killed = append(rig.killed, pid); return nil }
	rig.responder = responder

	must(t, os.WriteFile(responder.PasswdPath, []byte(
		"root:x:0:0::/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n"+
			"alice:x:1000:1000::/home/alice:/bin/bash\nceo:x:1001:1001::/home/ceo:/bin/bash\n"), 0o644))
	must(t, os.WriteFile(responder.ShadowPath, []byte("alice:$6$x:19000:0:99999:7:::\nceo:$6$y:19000:0:99999:7::20000:\n"), 0o600))
	must(t, os.WriteFile(responder.ResolvPath, []byte("nameserver 10.0.0.53\n"), 0o644))

	return rig
}

// command signs a command the way SEER does.
func (g *responderRig) command(action string, args map[string]any, mutate ...func(map[string]any)) Envelope {
	payload := map[string]any{
		"v": 1, "id": randomID(), "device": "skdevice1234", "tenant": 1, "action": action, "args": args,
		"dry_run": false, "issued": g.now.Unix(), "expires": g.now.Add(10 * time.Minute).Unix(),
	}
	for _, change := range mutate {
		change(payload)
	}

	signed, err := json.Marshal(payload)
	must(g.t, err)

	return Envelope{Signed: string(signed), Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(g.private, signed))}
}

func randomID() string {
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	return hex.EncodeToString(raw)
}

func (g *responderRig) do(action string, args map[string]any, mutate ...func(map[string]any)) CommandResult {
	return g.responder.Execute(g.command(action, args, mutate...))
}

// ---- tests ---------------------------------------------------------

func TestBlockRunsOnceAndRepeatsReturnTheFirstAnswer(t *testing.T) {
	g := newRig(t)
	envelope := g.command("block_ip", map[string]any{"ip": "45.33.32.156", "duration_seconds": 3600})

	first := g.responder.Execute(envelope)
	if first.Outcome != "ok" || !g.firewall.blocked["45.33.32.156"] {
		t.Fatalf("not blocked: %+v", first)
	}

	calls := g.firewall.calls
	again := g.responder.Execute(envelope)
	if again.Message != first.Message || g.firewall.calls != calls {
		t.Fatalf("command acted twice: %+v (calls %d -> %d)", again, calls, g.firewall.calls)
	}

	// The memory survives a restart.
	g2 := g.restart()
	if replay := g2.Execute(envelope); replay.Message != first.Message {
		t.Fatalf("restart forgot the command: %+v", replay)
	}
}

func (g *responderRig) restart() *Responder {
	g.t.Helper()
	responder, err := NewResponder(g.responder.Config, g.firewall, g.run)
	must(g.t, err)
	responder.Now = g.responder.Now
	responder.PasswdPath, responder.ShadowPath = g.responder.PasswdPath, g.responder.ShadowPath
	responder.LocalAddrs, responder.Gateways, responder.ServerIPs = g.responder.LocalAddrs, g.responder.Gateways, g.responder.ServerIPs
	return responder
}

func TestBadOrOutOfScopeCommandsAreRefusedWithoutActing(t *testing.T) {
	g := newRig(t)

	forged := g.command("block_ip", map[string]any{"ip": "45.33.32.156"})
	forged.Signed = strings.Replace(forged.Signed, "45.33.32.156", "45.33.32.157", 1)

	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	signedByStranger := g.command("block_ip", map[string]any{"ip": "45.33.32.156"})
	signedByStranger.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(otherKey, []byte(signedByStranger.Signed)))

	cases := map[string]Envelope{
		"tampered":     forged,
		"stranger":     signedByStranger,
		"other device": g.command("block_ip", map[string]any{"ip": "45.33.32.156"}, func(p map[string]any) { p["device"] = "skother" }),
		"expired":      g.command("block_ip", map[string]any{"ip": "45.33.32.156"}, func(p map[string]any) { p["expires"] = g.now.Add(-time.Second).Unix() }),
		"future": g.command("block_ip", map[string]any{"ip": "45.33.32.156"}, func(p map[string]any) {
			p["issued"] = g.now.Add(time.Hour).Unix()
			p["expires"] = g.now.Add(70 * time.Minute).Unix()
		}),
		"too long":       g.command("block_ip", map[string]any{"ip": "45.33.32.156"}, func(p map[string]any) { p["expires"] = g.now.Add(5 * time.Hour).Unix() }),
		"unknown action": g.command("run_shell", map[string]any{"cmd": "id"}),
		"bad id":         g.command("block_ip", map[string]any{"ip": "45.33.32.156"}, func(p map[string]any) { p["id"] = "../../etc/passwd" }),
		"wrong version":  g.command("block_ip", map[string]any{"ip": "45.33.32.156"}, func(p map[string]any) { p["v"] = 2 }),
		"garbage":        {Signed: "not json", Signature: "AAAA"},
	}

	for name, envelope := range cases {
		if result := g.responder.Execute(envelope); result.Outcome != "refused" {
			t.Errorf("%s: expected refusal, got %+v", name, result)
		}
	}

	if g.firewall.calls != 0 || len(g.run.calls) != 0 {
		t.Fatalf("a refused command still acted: firewall %d, runner %v", g.firewall.calls, g.run.calls)
	}
}

func TestProtectedAddressesAreNeverBlocked(t *testing.T) {
	g := newRig(t)

	for _, address := range []string{
		"127.0.0.1", "0.0.0.0", "224.0.0.1", "169.254.1.1", // special
		"10.0.0.5",     // this server
		"10.0.0.1",     // gateway
		"10.0.0.53",    // DNS
		"192.0.2.200",  // SEER
		"203.0.113.77", // protected network
		"198.51.100.9", // protected address
		"not-an-ip", "",
	} {
		if result := g.do("block_ip", map[string]any{"ip": address}); result.Outcome != "refused" {
			t.Errorf("%q should be refused, got %+v", address, result)
		}
	}

	if g.firewall.calls != 0 {
		t.Fatal("firewall touched")
	}
}

func TestPracticeModeChangesNothing(t *testing.T) {
	g := newRig(t)
	dry := func(p map[string]any) { p["dry_run"] = true }

	for _, result := range []CommandResult{
		g.do("block_ip", map[string]any{"ip": "45.33.32.156"}, dry),
		g.do("lock_account", map[string]any{"user": "alice"}, dry),
	} {
		if result.Outcome != "ok" || !strings.Contains(result.Message, "practice mode") {
			t.Fatalf("%+v", result)
		}
	}

	if g.firewall.calls != 0 || len(g.run.calls) != 0 || len(g.responder.journal.Blocks)+len(g.responder.journal.Locks) != 0 {
		t.Fatal("practice mode changed something")
	}
	// A practice run still applies the protections, so it is a true rehearsal.
	if g.do("block_ip", map[string]any{"ip": "10.0.0.1"}, dry).Outcome != "refused" {
		t.Fatal("practice mode skipped a protection")
	}
}

func TestBlocksExpireOnTheirOwnAndSEERIsTold(t *testing.T) {
	g := newRig(t)
	first := g.command("block_ip", map[string]any{"ip": "45.33.32.156", "duration_seconds": 120})
	g.responder.Execute(first)

	g.now = g.now.Add(60 * time.Second)
	g.responder.Expire()
	if !g.firewall.blocked["45.33.32.156"] {
		t.Fatal("expired early")
	}

	g.now = g.now.Add(2 * time.Minute)
	g.responder.Expire()
	if g.firewall.blocked["45.33.32.156"] || len(g.responder.journal.Blocks) != 0 {
		t.Fatal("block did not expire")
	}

	notes := g.responder.Notes()
	if len(notes) != 1 || !strings.Contains(notes[0].Message, "expired") {
		t.Fatalf("notes %+v", notes)
	}
	g.responder.Ack([]string{notes[0].ID})
	if len(g.responder.Notes()) != 0 {
		t.Fatal("note not acknowledged")
	}
}

func TestRestartRestoresBlocksThatShouldStillBeActive(t *testing.T) {
	g := newRig(t)
	g.do("block_ip", map[string]any{"ip": "45.33.32.156", "duration_seconds": 3600})

	// A reboot loses the firewall rules but not the journal.
	g.firewall.blocked = map[string]bool{}
	g.restart().Reconcile()

	if !g.firewall.blocked["45.33.32.156"] {
		t.Fatal("block was not restored")
	}
}

func TestBlockLimitAndExtension(t *testing.T) {
	g := newRig(t)

	for index := 1; index <= 3; index++ {
		if r := g.do("block_ip", map[string]any{"ip": fmt.Sprintf("45.33.32.%d", index)}); r.Outcome != "ok" {
			t.Fatal(r)
		}
	}
	if r := g.do("block_ip", map[string]any{"ip": "45.33.32.99"}); r.Outcome != "refused" || !strings.Contains(r.Message, "limit") {
		t.Fatalf("limit not enforced: %+v", r)
	}
	if r := g.do("block_ip", map[string]any{"ip": "45.33.32.1"}); r.Outcome != "ok" || !strings.Contains(r.Message, "extended") {
		t.Fatalf("extension: %+v", r)
	}
}

func TestFirewallFailureIsReportedAndNothingIsRemembered(t *testing.T) {
	g := newRig(t)
	g.firewall.failOn = "45.33.32.156"

	result := g.do("block_ip", map[string]any{"ip": "45.33.32.156"})
	if result.Outcome != "failed" || len(g.responder.journal.Blocks) != 0 {
		t.Fatalf("%+v", result)
	}
}

func TestUnblock(t *testing.T) {
	g := newRig(t)
	g.do("block_ip", map[string]any{"ip": "45.33.32.156"})

	if r := g.do("unblock_ip", map[string]any{"ip": "45.33.32.156"}); r.Outcome != "ok" || g.firewall.blocked["45.33.32.156"] {
		t.Fatalf("%+v", r)
	}
	if g.do("unblock_ip", map[string]any{"ip": "nonsense"}).Outcome != "refused" {
		t.Fatal("bad address accepted")
	}
}

func TestLockAndUnlockAccount(t *testing.T) {
	g := newRig(t)

	for name, user := range map[string]string{"root": "root", "system": "www-data", "protected": "ceo", "unknown": "ghost", "injection": "alice; rm -rf /"} {
		if r := g.do("lock_account", map[string]any{"user": user}); r.Outcome != "refused" {
			t.Errorf("%s should be refused: %+v", name, r)
		}
	}
	if len(g.run.calls) != 0 {
		t.Fatalf("a refused lock still ran %v", g.run.calls)
	}

	if r := g.do("lock_account", map[string]any{"user": "alice", "duration_seconds": 600}); r.Outcome != "ok" {
		t.Fatal(r)
	}
	if g.run.count("usermod -L -e 1 alice") != 1 {
		t.Fatalf("calls %v", g.run.calls)
	}

	// Locking again must not overwrite the remembered original expiry.
	g.do("lock_account", map[string]any{"user": "alice"})

	if r := g.do("unlock_account", map[string]any{"user": "alice"}); r.Outcome != "ok" {
		t.Fatal(r)
	}
	if g.run.count("usermod -U -e  alice") != 1 {
		t.Fatalf("original (empty) expiry not restored: %v", g.run.calls)
	}

	if r := g.do("unlock_account", map[string]any{"user": "alice"}); r.Outcome != "refused" {
		t.Fatalf("unlocked something SEER did not lock: %+v", r)
	}
}

func TestLockRemembersAnExistingAccountExpiry(t *testing.T) {
	g := newRig(t)
	// "ceo" has an expiry in shadow but is protected; use a copy for alice.
	must(t, os.WriteFile(g.responder.ShadowPath, []byte("alice:$6$x:19000:0:99999:7::20500:\n"), 0o600))

	g.do("lock_account", map[string]any{"user": "alice"})
	g.do("unlock_account", map[string]any{"user": "alice"})

	if g.run.count("usermod -U -e 20500 alice") != 1 {
		t.Fatalf("expiry not restored: %v", g.run.calls)
	}
}

func TestLocksExpireOnTheirOwn(t *testing.T) {
	g := newRig(t)
	g.do("lock_account", map[string]any{"user": "alice", "duration_seconds": 120})

	g.now = g.now.Add(3 * time.Minute)
	g.responder.Expire()

	if g.run.count("usermod -U") != 1 || len(g.responder.journal.Locks) != 0 {
		t.Fatalf("lock not lifted: %v", g.run.calls)
	}
}

func (g *responderRig) session(user, tty string, pid int, comm string) {
	g.t.Helper()
	record := utmpRecord(7, int32(pid), tty, user, "45.33.32.156", 1700000000)
	must(g.t, os.WriteFile(g.responder.UtmpPath, record, 0o644))
	dir := filepath.Join(g.responder.ProcDir, fmt.Sprint(pid))
	must(g.t, os.MkdirAll(dir, 0o755))
	must(g.t, os.WriteFile(filepath.Join(dir, "comm"), []byte(comm+"\n"), 0o644))
}

func TestEndSession(t *testing.T) {
	g := newRig(t)
	g.session("alice", "pts/2", 4242, "sshd-session")

	if r := g.do("end_session", map[string]any{"user": "alice", "tty": "pts/2", "pid": 4242}); r.Outcome != "ok" {
		t.Fatal(r)
	}
	if g.run.count("pkill -KILL -t pts/2 -u alice") != 1 || len(g.killed) != 1 || g.killed[0] != 4242 {
		t.Fatalf("calls %v killed %v", g.run.calls, g.killed)
	}
}

func TestEndSessionRefusesToSignalAnythingElse(t *testing.T) {
	g := newRig(t)
	g.session("alice", "pts/2", 4242, "postgres") // the record is stale and the pid was reused

	cases := []map[string]any{
		{"user": "alice", "tty": "pts/2", "pid": 4242},     // not a login process
		{"user": "alice", "tty": "pts/2", "pid": 1},        // init
		{"user": "bob", "tty": "pts/2", "pid": 4242},       // wrong user
		{"user": "alice", "tty": "/dev/sda", "pid": 4242},  // not a terminal
		{"user": "alice", "tty": "pts/2; id", "pid": 4242}, // injection
	}

	for _, args := range cases {
		if r := g.do("end_session", args); r.Outcome == "ok" && len(g.killed) > 0 {
			t.Errorf("signalled something for %v: %+v", args, r)
		}
	}

	if len(g.killed) != 0 || g.run.count("pkill") != 0 {
		t.Fatalf("killed %v calls %v", g.killed, g.run.calls)
	}

	// A session that already ended is a successful no-op.
	g.session("carol", "pts/9", 5000, "sshd")
	if r := g.do("end_session", map[string]any{"user": "alice", "tty": "pts/2", "pid": 4242}); r.Outcome != "ok" || !strings.Contains(r.Message, "no longer") {
		t.Fatalf("%+v", r)
	}
}

func TestResetRemovesEverything(t *testing.T) {
	g := newRig(t)
	g.do("block_ip", map[string]any{"ip": "45.33.32.156"})
	g.do("lock_account", map[string]any{"user": "alice"})

	message := g.responder.Reset()
	if len(g.firewall.blocked) != 0 || len(g.responder.journal.Blocks) != 0 || len(g.responder.journal.Locks) != 0 || !strings.Contains(message, "1 blocks") {
		t.Fatalf("%s", message)
	}
}

// ---- firewall command lines ------------------------------------------

func TestIptablesUsesOnlySEERChainsAndFixedArguments(t *testing.T) {
	run := &fakeRunner{fail: map[string]string{" -C ": "no such rule"}}
	firewall := &iptablesFirewall{run: run}

	must(t, firewall.Block(net.ParseIP("45.33.32.156")))
	must(t, firewall.Block(net.ParseIP("2001:db8::1")))

	joined := strings.Join(run.calls, "\n")
	for _, want := range []string{
		"iptables -w -A SEER-BLOCK -s 45.33.32.156 -j DROP",
		"iptables -w -A SEER-BLOCK-OUT -d 45.33.32.156 -j DROP",
		"ip6tables -w -A SEER-BLOCK -s 2001:db8::1 -j DROP",
		"iptables -w -I INPUT 1 -j SEER-BLOCK",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in\n%s", want, joined)
		}
	}

	for _, call := range run.calls {
		if strings.Contains(call, "-F INPUT") || strings.Contains(call, "-F OUTPUT") || strings.Contains(call, "-P ") {
			t.Errorf("touched chains that are not SEER's: %s", call)
		}
	}
}

type scriptedRunner struct {
	output map[string]string
	calls  []string
}

func (s *scriptedRunner) Run(name string, args ...string) (string, error) {
	call := name + " " + strings.Join(args, " ")
	s.calls = append(s.calls, call)
	for fragment, out := range s.output {
		if strings.Contains(call, fragment) {
			return out, nil
		}
	}
	return "", nil
}

func TestNftUnblockDeletesByHandle(t *testing.T) {
	run := &scriptedRunner{output: map[string]string{
		"-a list chain inet seer input": "table inet seer {\n chain input {\n  ip saddr 45.33.32.156 drop # handle 7\n  ip saddr 45.33.32.157 drop # handle 8\n }\n}",
	}}
	firewall := &nftFirewall{run: run}

	must(t, firewall.Unblock(net.ParseIP("45.33.32.156")))

	joined := strings.Join(run.calls, "\n")
	if !strings.Contains(joined, "delete rule inet seer input handle 7") || strings.Contains(joined, "handle 8") {
		t.Fatalf("wrong rule deleted:\n%s", joined)
	}
}

// ---- the courier, end to end over a real socket ------------------------

func TestCourierRunsSEERsCommandsThroughTheHelperAndReports(t *testing.T) {
	g := newRig(t)
	g.responder.Config.Socket = filepath.Join(g.dir, "r.sock")

	listener, err := net.Listen("unix", g.responder.Config.Socket)
	must(t, err)
	t.Cleanup(func() { listener.Close() })
	go g.responder.Serve(listener, nil)

	good := g.command("block_ip", map[string]any{"ip": "45.33.32.156", "duration_seconds": 3600})
	forged := g.command("block_ip", map[string]any{"ip": "45.33.32.200"})
	forged.Signed = strings.Replace(forged.Signed, "45.33.32.200", "45.33.32.201", 1)
	goodID := idOf(t, good)
	forgedID := idOf(t, forged)

	var mu sync.Mutex
	reports := map[string]string{}
	pollBody, _ := json.Marshal(map[string]any{"commands": []map[string]string{
		{"id": goodID, "signed": good.Signed, "signature": good.Signature},
		{"id": forgedID, "signed": forged.Signed, "signature": forged.Signature},
	}})
	serverUp := true

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		if !serverUp {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}

		switch {
		case strings.HasSuffix(r.URL.Path, "/commands/poll"):
			_, _ = w.Write(pollBody)
			pollBody, _ = json.Marshal(map[string]any{"commands": []any{}})
		case strings.Contains(r.URL.Path, "/result"):
			body, _ := io.ReadAll(r.Body)
			var parsed struct{ Outcome string }
			_ = json.Unmarshal(body, &parsed)
			parts := strings.Split(r.URL.Path, "/")
			reports[parts[len(parts)-2]] = parsed.Outcome
		}
	}))
	t.Cleanup(server.Close)

	client, err := NewClient(&Config{ServerURL: server.URL, APIKey: "k"})
	must(t, err)

	courier := &courier{Client: client, Status: NewStatus(), Socket: g.responder.Config.Socket, unreported: map[string]CommandResult{}}
	courier.Tick(context.Background())

	mu.Lock()
	snapshot := map[string]string{}
	for key, value := range reports {
		snapshot[key] = value
	}
	mu.Unlock()

	if snapshot[goodID] != "ok" || snapshot[forgedID] != "refused" {
		t.Fatalf("reports %v", snapshot)
	}
	if !g.firewall.blocked["45.33.32.156"] || g.firewall.blocked["45.33.32.201"] || g.firewall.blocked["45.33.32.200"] {
		t.Fatalf("firewall state %v", g.firewall.blocked)
	}

	courier.Tick(context.Background()) // the next round reports the new state
	status := courier.Status.Response()
	if !status.Ready || status.ActiveBlocks != 1 {
		t.Fatalf("status %+v", status)
	}
}

func idOf(t *testing.T, envelope Envelope) string {
	t.Helper()
	var parsed struct {
		ID string `json:"id"`
	}
	must(t, json.Unmarshal([]byte(envelope.Signed), &parsed))
	return parsed.ID
}

func TestCourierRetriesAnAnswerSEERMissedAndPassesOnExpiries(t *testing.T) {
	g := newRig(t)
	g.responder.Config.Socket = filepath.Join(g.dir, "r.sock")
	listener, err := net.Listen("unix", g.responder.Config.Socket)
	must(t, err)
	t.Cleanup(func() { listener.Close() })
	go g.responder.Serve(listener, nil)

	command := g.command("block_ip", map[string]any{"ip": "45.33.32.156", "duration_seconds": 60})
	id := idOf(t, command)

	var mu sync.Mutex
	accept := false
	var results []string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		switch {
		case strings.HasSuffix(r.URL.Path, "/commands/poll"):
			body, _ := json.Marshal(map[string]any{"commands": []map[string]string{{"id": id, "signed": command.Signed, "signature": command.Signature}}})
			if accept {
				body = []byte(`{"commands":[]}`)
			}
			_, _ = w.Write(body)
		case strings.Contains(r.URL.Path, "/result"):
			if !accept {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			raw, _ := io.ReadAll(r.Body)
			var parsed struct{ Outcome string }
			_ = json.Unmarshal(raw, &parsed)
			results = append(results, parsed.Outcome)
		}
	}))
	t.Cleanup(server.Close)

	client, err := NewClient(&Config{ServerURL: server.URL, APIKey: "k"})
	must(t, err)
	courier := &courier{Client: client, Status: NewStatus(), Socket: g.responder.Config.Socket, unreported: map[string]CommandResult{}}

	courier.Tick(context.Background()) // SEER cannot take the answer
	if len(courier.unreported) != 1 {
		t.Fatal("the answer was not kept for retry")
	}

	mu.Lock()
	accept = true
	mu.Unlock()

	courier.Tick(context.Background())
	mu.Lock()
	got := append([]string(nil), results...)
	mu.Unlock()

	if len(got) != 1 || got[0] != "ok" || len(courier.unreported) != 0 {
		t.Fatalf("results %v unreported %v", got, courier.unreported)
	}
	if g.firewall.calls != 1 {
		t.Fatalf("the block ran %d times", g.firewall.calls)
	}

	// The block runs out; SEER is told the command was undone.
	g.now = g.now.Add(5 * time.Minute)
	g.responder.Expire()
	courier.Tick(context.Background())

	mu.Lock()
	defer mu.Unlock()
	if len(results) != 2 || results[1] != "undone" || len(g.responder.Notes()) != 0 {
		t.Fatalf("results %v notes %v", results, g.responder.Notes())
	}
}

func TestLoadResponderConfigRejectsBadKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "r.json")

	must(t, os.WriteFile(path, []byte(`{"public_key":"bm90LWEta2V5","device":"x"}`), 0o600))
	if _, err := LoadResponderConfig(path); err == nil {
		t.Fatal("accepted a key of the wrong length")
	}

	public, _, _ := ed25519.GenerateKey(rand.Reader)
	must(t, os.WriteFile(path, []byte(fmt.Sprintf(`{"public_key":%q}`, base64.StdEncoding.EncodeToString(public))), 0o600))
	if _, err := LoadResponderConfig(path); err == nil {
		t.Fatal("accepted a config without a device")
	}
}

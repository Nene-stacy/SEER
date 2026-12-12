package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

// The response helper. It is the only part of SEER that runs as root, so
// it is deliberately small and strict:
//
//   - It does only the actions listed in this file. No shell, no
//     arbitrary commands.
//   - It verifies SEER's signature on every command itself, so even a
//     fully compromised agent process cannot make it do anything SEER
//     did not sign.
//   - A command names one device, expires in minutes and runs once.
//   - It refuses protected targets (gateway, DNS, SEER itself, the
//     server's own addresses, administrator-listed addresses).
//   - Blocks and locks expire on their own and can always be undone.
//   - It keeps a journal, so a restart neither forgets nor repeats work.

type ResponderConfig struct {
	PublicKey string `json:"public_key"` // SEER's Ed25519 command key, base64
	Device    string `json:"device"`     // this device's key prefix
	ServerURL string `json:"server_url"`

	Socket  string `json:"socket"`
	Journal string `json:"journal"`

	// Never block these addresses or networks.
	Protected []string `json:"protected"`
	// Never lock these accounts.
	ProtectedUsers []string `json:"protected_users"`
	// Accounts below this user ID (system accounts, root) are never locked.
	MinUserID int `json:"min_uid"`
	MaxBlocks int `json:"max_blocks"`
}

func LoadResponderConfig(path string) (*ResponderConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read responder config %s: %w", path, err)
	}

	var cfg ResponderConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("responder config is not valid JSON: %w", err)
	}

	if cfg.Socket == "" {
		cfg.Socket = defaultResponderSocket
	}
	if cfg.Journal == "" {
		cfg.Journal = defaultJournalPath
	}
	// Linux: user IDs below this are system accounts and root.
	// Windows: RIDs below this are built-in accounts (Administrator 500,
	// Guest 501, DefaultAccount 503, ...). Neither is ever locked.
	if cfg.MinUserID <= 0 {
		cfg.MinUserID = 1000
	}
	if cfg.MaxBlocks <= 0 {
		cfg.MaxBlocks = 100
	}

	key, err := base64.StdEncoding.DecodeString(cfg.PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("responder config: public_key must be SEER's base64 Ed25519 key")
	}
	if cfg.Device == "" {
		return nil, errors.New("responder config: device is missing")
	}

	return &cfg, nil
}

// ---- journal ----------------------------------------------------------

type CommandResult struct {
	Outcome string         `json:"outcome"` // ok, failed, refused
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

type seenEntry struct {
	Expires int64         `json:"expires"`
	Result  CommandResult `json:"result"`
}

type blockEntry struct {
	Until   int64  `json:"until"`
	Command string `json:"command"`
}

type lockEntry struct {
	PrevExpire string `json:"prev_expire"`
	Until      int64  `json:"until"`
	Command    string `json:"command"`
}

// Note is something that happened without a command, for example a
// block that expired. The agent passes it on to SEER.
type Note struct {
	ID      string `json:"id"`
	Command string `json:"command"`
	Message string `json:"message"`
}

type Journal struct {
	Seen   map[string]seenEntry  `json:"seen"`
	Blocks map[string]blockEntry `json:"blocks"`
	Locks  map[string]lockEntry  `json:"locks"`
	Notes  []Note                `json:"notes"`

	// Endpoint actions (responder_endpoint.go). Everything SEER moves or
	// removes is kept here so it can be put back exactly as it was.
	Quarantine map[string]quarantineEntry `json:"quarantine,omitempty"`
	Removed    map[string]removalEntry    `json:"removed,omitempty"`
	Isolation  *isolationEntry            `json:"isolation,omitempty"`
}

func newJournal() *Journal {
	return &Journal{
		Seen: map[string]seenEntry{}, Blocks: map[string]blockEntry{}, Locks: map[string]lockEntry{},
		Quarantine: map[string]quarantineEntry{}, Removed: map[string]removalEntry{},
	}
}

// ---- responder --------------------------------------------------------

type Responder struct {
	Config   *ResponderConfig
	Firewall Firewall
	Run      Runner
	Now      func() time.Time

	// File locations, replaceable in tests.
	PasswdPath, ShadowPath, GroupPath, UtmpPath, ResolvPath, ProcDir string
	// Own addresses, gateways and DNS servers, replaceable in tests.
	LocalAddrs func() []net.IP
	Gateways   func() []net.IP
	DNSServers func() []net.IP
	ServerIPs  func() []net.IP
	Kill       func(pid int) error

	// Endpoint actions: ending malware, quarantine, persistence removal and
	// isolation (responder_endpoint.go). Set per operating system in
	// setPlatformDefaults and replaced by fakes in tests.
	Windows bool
	// ProcessExecutable names the program a process runs (shown) and a path
	// its bytes can be read from (readable; /proc/<pid>/exe on Linux, so a
	// program that deleted itself can still be fingerprinted).
	ProcessExecutable func(pid int) (shown, readable string, err error)
	ProcessList       func() []int
	ForceKill         func(pid int) error
	Registry          registryEditor
	QuarantineDir     string
	TasksDir          string
	SystemRoot        string
	// Folders SEER never moves files out of, and the exceptions inside them.
	ProtectedDirs  []string
	ProtectedFiles []string
	AllowedDirs    []string
	// The agent's own program and state. Never touched.
	SelfPaths []string

	mu      sync.Mutex
	journal *Journal
	pub     ed25519.PublicKey
}

func NewResponder(cfg *ResponderConfig, firewall Firewall, run Runner) (*Responder, error) {
	raw, _ := base64.StdEncoding.DecodeString(cfg.PublicKey)

	r := &Responder{
		Config: cfg, Firewall: firewall, Run: run, Now: time.Now,
		pub: ed25519.PublicKey(raw), journal: newJournal(),
	}

	r.LocalAddrs = localAddresses
	r.ServerIPs = func() []net.IP { return resolveHost(cfg.ServerURL) }

	// Gateways, DNS servers, account files and how to end a process differ
	// per operating system (responder_accounts_unix.go / _windows.go).
	r.setPlatformDefaults()

	// Quarantined files live next to the journal, in a folder only the
	// helper can read.
	r.QuarantineDir = filepath.Join(filepath.Dir(cfg.Journal), "quarantine")
	r.SelfPaths = append(r.SelfPaths, filepath.Dir(cfg.Journal))
	if self, err := os.Executable(); err == nil {
		r.SelfPaths = append(r.SelfPaths, self)
	}

	if err := r.loadJournal(); err != nil {
		return nil, err
	}

	return r, nil
}

func localAddresses() []net.IP {
	var ips []net.IP
	addrs, _ := net.InterfaceAddrs()
	for _, addr := range addrs {
		if network, ok := addr.(*net.IPNet); ok {
			ips = append(ips, network.IP)
		}
	}
	return ips
}

func resolveHost(serverURL string) []net.IP {
	parsed, err := url.Parse(serverURL)
	if err != nil || parsed.Hostname() == "" {
		return nil
	}
	if ip := net.ParseIP(parsed.Hostname()); ip != nil {
		return []net.IP{ip}
	}
	ips, _ := net.LookupIP(parsed.Hostname())
	return ips
}

func (r *Responder) loadJournal() error {
	raw, err := os.ReadFile(r.Config.Journal)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	journal := newJournal()
	if err := json.Unmarshal(raw, journal); err != nil {
		return fmt.Errorf("journal %s is damaged: %w", r.Config.Journal, err)
	}
	if journal.Seen == nil {
		journal.Seen = map[string]seenEntry{}
	}
	if journal.Blocks == nil {
		journal.Blocks = map[string]blockEntry{}
	}
	if journal.Locks == nil {
		journal.Locks = map[string]lockEntry{}
	}
	if journal.Quarantine == nil {
		journal.Quarantine = map[string]quarantineEntry{}
	}
	if journal.Removed == nil {
		journal.Removed = map[string]removalEntry{}
	}

	r.journal = journal
	return nil
}

// save must be called with r.mu held.
func (r *Responder) save() error {
	raw, err := json.Marshal(r.journal)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(r.Config.Journal), 0o700); err != nil {
		return err
	}

	temp := r.Config.Journal + ".tmp"
	if err := os.WriteFile(temp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(temp, r.Config.Journal)
}

// ---- executing a command ---------------------------------------------

// Envelope is exactly what SEER sends: the command as one JSON string plus
// its signature. We verify the signature over those exact bytes (not over a
// re-encoded copy), so nobody can slip in a different command that happens
// to look the same once parsed.
type Envelope struct {
	Signed    string `json:"signed"`
	Signature string `json:"signature"`
}

// commandPayload is the signed command after it has been verified. Every
// field is covered by the signature, so none of them can be altered on the
// way here (by the agent, by the network, or by anyone on this machine).
type commandPayload struct {
	Version int            `json:"v"`
	ID      string         `json:"id"`
	Device  string         `json:"device"`
	Action  string         `json:"action"`
	RawArgs map[string]any `json:"args"`
	DryRun  bool           `json:"dry_run"`
	Issued  int64          `json:"issued"`
	Expires int64          `json:"expires"`
}

// Command ids are random 128-bit values written as 32 hex characters.
var commandID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// refused builds the "I did not do this, and here is why" answer. SEER shows
// the message to the analyst, so write it in plain words.
func refused(format string, args ...any) CommandResult {
	return CommandResult{Outcome: "refused", Message: fmt.Sprintf(format, args...)}
}

// Execute is the only door into this helper. It checks, in this order:
//  1. the signature (proves the command really came from SEER),
//  2. whether we already ran this command (replay protection),
//  3. that it is addressed to this device and is still fresh,
//
// and only then performs it. If any check fails nothing on the server is
// changed. The same command sent twice returns the first result instead of
// acting again.
func (r *Responder) Execute(envelope Envelope) CommandResult {
	r.mu.Lock()
	defer r.mu.Unlock()

	signature, err := base64.StdEncoding.DecodeString(envelope.Signature)
	if err != nil || !ed25519.Verify(r.pub, []byte(envelope.Signed), signature) {
		return refused("the signature is not valid for SEER's key")
	}

	var command commandPayload
	decoder := json.NewDecoder(bytes.NewReader([]byte(envelope.Signed)))
	decoder.UseNumber()
	if err := decoder.Decode(&command); err != nil {
		return refused("the command cannot be read")
	}

	now := r.Now()

	// A command already handled returns its first result and never acts
	// twice. This matters because the agent retries when SEER did not
	// receive the answer; without it a retry could block or lock twice.
	if previous, ok := r.journal.Seen[command.ID]; ok && command.Device == r.Config.Device {
		return previous.Result
	}

	// Freshness rules. A captured command is useless to an attacker: it is
	// tied to this device, expires quickly, and can only run once.
	switch {
	case command.Version != 1:
		return refused("unsupported command version")
	case !commandID.MatchString(command.ID):
		return refused("bad command identifier")
	case command.Device != r.Config.Device:
		return refused("this command is for a different device")
	case command.Expires < now.Unix():
		return refused("the command has expired")
	// Two minutes of clock difference between SEER and this server is fine,
	// more than that is refused so a wrong clock cannot stretch a command's life.
	case command.Issued > now.Unix()+120:
		return refused("the command is dated in the future (check this server's clock)")
	case command.Expires-command.Issued > 3600:
		return refused("the command's lifetime is too long")
	}

	result := r.perform(command, now)

	// Remember the command until well after it would have expired, so a
	// replay is recognised for as long as the command could be valid.
	r.journal.Seen[command.ID] = seenEntry{Expires: command.Expires + 3600, Result: result}
	r.prune(now)

	if err := r.save(); err != nil {
		// Without a journal we could repeat work after a restart; say so.
		result.Message += " (warning: the journal could not be saved: " + err.Error() + ")"
	}

	return result
}

// prune forgets old command ids so the journal file does not grow forever.
func (r *Responder) prune(now time.Time) {
	for id, entry := range r.journal.Seen {
		if entry.Expires < now.Unix() {
			delete(r.journal.Seen, id)
		}
	}
}

// intArg reads a number from the command's arguments. JSON numbers arrive as
// json.Number (our decoder) or float64 (tests), so accept both.
func intArg(args map[string]any, name string) (int64, bool) {
	switch value := args[name].(type) {
	case json.Number:
		parsed, err := value.Int64()
		return parsed, err == nil
	case float64:
		return int64(value), true
	}
	return 0, false
}

func stringArg(args map[string]any, name string) string {
	value, _ := args[name].(string)
	return value
}

// clampSeconds keeps a duration sane: never under a minute (too short to be
// useful) and never over a week (a forgotten block should not last forever).
// A missing or zero value falls back to the default for that action.
func clampSeconds(seconds int64, fallback int64) int64 {
	if seconds <= 0 {
		seconds = fallback
	}
	return max(60, min(seconds, 7*24*3600))
}

// perform maps an action name to the code that does it. The list is fixed on
// purpose: SEER can ask for these things and nothing else, so even a fully
// compromised SEER server cannot make this root helper run an arbitrary
// command. Every action that changes the machine has an opposite here too.
func (r *Responder) perform(command commandPayload, now time.Time) CommandResult {
	args := command.RawArgs
	if args == nil {
		args = map[string]any{}
	}

	switch command.Action {
	case "block_ip":
		seconds, _ := intArg(args, "duration_seconds")
		return r.blockIP(command, stringArg(args, "ip"), clampSeconds(seconds, 3600), now)
	case "unblock_ip":
		return r.unblockIP(command, stringArg(args, "ip"), "removed on request")
	case "lock_account":
		seconds, _ := intArg(args, "duration_seconds")
		return r.lockAccount(command, stringArg(args, "user"), clampSeconds(seconds, 24*3600), now)
	case "unlock_account":
		return r.unlockAccount(command, stringArg(args, "user"), "unlocked on request")
	case "end_session":
		pid, _ := intArg(args, "pid")
		return r.endSession(command, stringArg(args, "user"), stringArg(args, "tty"), int(pid))
	case "kill_process":
		pid, _ := intArg(args, "pid")
		all, _ := args["all_instances"].(bool)
		return r.killProcess(command, int(pid), stringArg(args, "sha256"), stringArg(args, "path"), all)
	case "quarantine_file":
		return r.quarantineFile(command, stringArg(args, "path"), stringArg(args, "sha256"), now)
	case "restore_file":
		return r.restoreFile(command, stringArg(args, "quarantine_id"))
	case "remove_persistence":
		return r.removePersistence(command, stringArg(args, "category"), stringArg(args, "path"), stringArg(args, "sha256"), now)
	case "restore_persistence":
		return r.restorePersistence(command, stringArg(args, "backup_id"))
	case "isolate_host":
		seconds, _ := intArg(args, "duration_seconds")
		return r.isolateHost(command, clampSeconds(seconds, 4*3600), now)
	case "release_host":
		return r.releaseHost(command, "released on request")
	}

	return refused("%q is not an action this helper performs", command.Action)
}

// ---- block ------------------------------------------------------------

// protectedReason answers "why must we never block this address?". Blocking
// the wrong address can lock everyone out of the server (the gateway, the DNS
// server, our own address) or cut it off from SEER. These checks run on the
// server itself and do not rely on SEER's own checks. An empty string means
// it is safe to block.
func (r *Responder) protectedReason(ip net.IP) string {
	switch {
	case ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast():
		return "it is a loopback, multicast or link-local address"
	}

	for _, local := range r.LocalAddrs() {
		if local.Equal(ip) {
			return "it is one of this server's own addresses"
		}
	}

	for _, gateway := range r.Gateways() {
		if gateway.Equal(ip) {
			return "it is this server's network gateway"
		}
	}

	for _, dns := range r.DNSServers() {
		if dns.Equal(ip) {
			return "it is this server's DNS server"
		}
	}

	for _, server := range r.ServerIPs() {
		if server.Equal(ip) {
			return "it is SEER's own server"
		}
	}

	for _, entry := range r.Config.Protected {
		if _, network, err := net.ParseCIDR(entry); err == nil && network.Contains(ip) {
			return "it is in the protected network " + entry
		}
		if parsed := net.ParseIP(entry); parsed != nil && parsed.Equal(ip) {
			return "it is on this server's protected list"
		}
	}

	return ""
}

// blockIP adds a firewall rule that drops traffic from one address and
// records it in the journal with an end time, so it is lifted automatically.
// Asking again for an address that is already blocked just extends the time.
func (r *Responder) blockIP(command commandPayload, address string, seconds int64, now time.Time) CommandResult {
	ip := net.ParseIP(address)
	if ip == nil {
		return refused("%q is not an IP address", address)
	}

	if reason := r.protectedReason(ip); reason != "" {
		return refused("will not block %s: %s", ip, reason)
	}

	key := ip.String()
	_, already := r.journal.Blocks[key]

	// A cap on active blocks stops a runaway rule set (or an attacker feeding
	// us thousands of addresses) from slowing the firewall down.
	if !already && len(r.journal.Blocks) >= r.Config.MaxBlocks {
		return refused("already %d blocks active (limit %d)", len(r.journal.Blocks), r.Config.MaxBlocks)
	}

	until := now.Add(time.Duration(seconds) * time.Second)

	// Practice mode: every safety check above still ran, but we stop before
	// touching the firewall, so a team can see what SEER would do first.
	if command.DryRun {
		return CommandResult{Outcome: "ok", Message: fmt.Sprintf("practice mode: would block %s for %s using %s", ip, humanDuration(seconds), r.Firewall.Name())}
	}

	if err := r.Firewall.Block(ip); err != nil {
		return CommandResult{Outcome: "failed", Message: "could not add the firewall rule: " + err.Error()}
	}

	r.journal.Blocks[key] = blockEntry{Until: until.Unix(), Command: command.ID}

	verb := "blocked"
	if already {
		verb = "block extended for"
	}

	return CommandResult{
		Outcome: "ok",
		Message: fmt.Sprintf("%s %s for %s (%s)", verb, ip, humanDuration(seconds), r.Firewall.Name()),
		Details: map[string]any{"ip": key, "until": until.UTC().Format(time.RFC3339), "firewall": r.Firewall.Name()},
	}
}

// unblockIP removes a block early. It has no protected-address check because
// removing a rule can only make the server more open, never lock anyone out.
func (r *Responder) unblockIP(command commandPayload, address, reason string) CommandResult {
	ip := net.ParseIP(address)
	if ip == nil {
		return refused("%q is not an IP address", address)
	}

	if command.DryRun {
		return CommandResult{Outcome: "ok", Message: "practice mode: would unblock " + ip.String()}
	}

	if err := r.Firewall.Unblock(ip); err != nil {
		return CommandResult{Outcome: "failed", Message: "could not remove the firewall rule: " + err.Error()}
	}

	delete(r.journal.Blocks, ip.String())
	return CommandResult{Outcome: "ok", Message: fmt.Sprintf("%s unblocked (%s)", ip, reason)}
}

// humanDuration turns seconds into words an analyst reads in the dashboard.
func humanDuration(seconds int64) string {
	duration := time.Duration(seconds) * time.Second
	switch {
	case duration >= 48*time.Hour:
		return fmt.Sprintf("%d days", int(duration.Hours()/24))
	case duration >= time.Hour:
		return fmt.Sprintf("%.0f hours", duration.Hours())
	}
	return fmt.Sprintf("%.0f minutes", duration.Minutes())
}

// ---- expiry and restart -----------------------------------------------

// Expire lifts blocks and locks whose time is up, and leaves a note for SEER
// about each so the dashboard shows "lifted automatically". It runs every few
// seconds. If an undo fails it simply tries again on the next round, so a
// temporary firewall problem never leaves a block in place for good.
func (r *Responder) Expire() {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.Now().Unix()
	changed := false

	for address, entry := range r.journal.Blocks {
		if entry.Until > now {
			continue
		}
		if ip := net.ParseIP(address); ip != nil {
			if err := r.Firewall.Unblock(ip); err != nil {
				continue // try again next round
			}
		}
		delete(r.journal.Blocks, address)
		r.journal.Notes = append(r.journal.Notes, Note{ID: "expire-" + entry.Command, Command: entry.Command, Message: "block on " + address + " expired and was removed"})
		changed = true
	}

	for user, entry := range r.journal.Locks {
		if entry.Until > now {
			continue
		}
		if err := r.restoreAccount(user, entry.PrevExpire); err != nil {
			continue
		}
		delete(r.journal.Locks, user)
		r.journal.Notes = append(r.journal.Notes, Note{ID: "expire-" + entry.Command, Command: entry.Command, Message: "lock on " + user + " expired and was removed"})
		changed = true
	}

	if entry := r.journal.Isolation; entry != nil && entry.Until <= now {
		if r.endIsolation() == nil {
			r.journal.Notes = append(r.journal.Notes, Note{ID: "expire-" + entry.Command, Command: entry.Command, Message: "network isolation expired and was lifted"})
			changed = true
		}
	}

	if changed {
		_ = r.save()
	}
}

// Reconcile runs when the helper starts. Firewall rules disappear on reboot,
// but the journal remembers them, so blocks that should still be active are
// put back. Without this a reboot would quietly end every block.
func (r *Responder) Reconcile() {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := r.Now().Unix()

	for address, entry := range r.journal.Blocks {
		if entry.Until <= now {
			continue
		}
		if ip := net.ParseIP(address); ip != nil {
			_ = r.Firewall.Block(ip)
		}
	}

	// Isolation rules do not survive a reboot on Linux either.
	if entry := r.journal.Isolation; entry != nil && entry.Until > now {
		if isolator, ok := r.Firewall.(Isolator); ok {
			_, _ = isolator.Isolate(parseNets(entry.Allowed))
		}
	}
}

// Notes returns what happened on its own since the agent last asked.
func (r *Responder) Notes() []Note {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]Note(nil), r.journal.Notes...)
}

func (r *Responder) Ack(ids []string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	acked := map[string]bool{}
	for _, id := range ids {
		acked[id] = true
	}

	kept := r.journal.Notes[:0]
	for _, note := range r.journal.Notes {
		if !acked[note.ID] {
			kept = append(kept, note)
		}
	}
	r.journal.Notes = kept
	_ = r.save()
}

type ResponderStatus struct {
	Ready          bool   `json:"ready"`
	ActiveBlocks   int    `json:"active_blocks"`
	LockedAccounts int    `json:"locked_accounts"`
	Quarantined    int    `json:"quarantined"`
	Isolated       bool   `json:"isolated"`
	Message        string `json:"message,omitempty"`
}

func (r *Responder) Status() ResponderStatus {
	r.mu.Lock()
	defer r.mu.Unlock()

	return ResponderStatus{
		Ready: true, ActiveBlocks: len(r.journal.Blocks), LockedAccounts: len(r.journal.Locks),
		Quarantined: len(r.journal.Quarantine), Isolated: r.journal.Isolation != nil,
		Message: "using " + r.Firewall.Name(),
	}
}

// Reset removes everything SEER added: the operator's local kill switch.
func (r *Responder) Reset() string {
	r.mu.Lock()
	defer r.mu.Unlock()

	_ = r.Firewall.Reset()

	unlocked := 0
	for user, entry := range r.journal.Locks {
		if err := r.restoreAccount(user, entry.PrevExpire); err == nil {
			unlocked++
		}
	}

	isolated := ""
	if r.journal.Isolation != nil && r.endIsolation() == nil {
		isolated = ", lifted network isolation"
	}

	// Quarantined files and removed autoruns are deliberately left as they
	// are: putting malware back is not what a kill switch is for. They stay
	// in the journal, so SEER can still restore them one by one.
	blocks := len(r.journal.Blocks)
	r.journal.Blocks = map[string]blockEntry{}
	r.journal.Locks = map[string]lockEntry{}
	_ = r.save()

	return fmt.Sprintf("removed %d blocks and unlocked %d accounts%s", blocks, unlocked, isolated)
}

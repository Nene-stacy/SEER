//go:build !windows

package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseAuthorizedKeysFingerprintMatchesSSHKeygen(t *testing.T) {
	line := `command="/usr/bin/backup --now",no-pty ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEiD8zD/B/CoDuUMSxW/WdPrzguas1fdsUImO76hkAQN ops@laptop`

	keys := parseAuthorizedKeys("# comment\n\n" + line + "\nnot a key line\n")
	if len(keys) != 1 {
		t.Fatalf("got %d keys", len(keys))
	}

	key := keys[0]
	if key.Fingerprint != "SHA256:Zja7RWNKT/Ha8qAQ2oesu3jtr4xeg/Gd2n5peeHjdxI" {
		t.Fatalf("fingerprint %s", key.Fingerprint)
	}
	if key.Type != "ssh-ed25519" || key.Comment != "ops@laptop" || !strings.Contains(key.Options, `command="/usr/bin/backup --now"`) {
		t.Fatalf("bad key %+v", key)
	}
}

func utmpRecord(kind int16, pid int32, line, user, host string, since int32) []byte {
	record := make([]byte, utmpRecordSize)
	binary.LittleEndian.PutUint16(record[0:2], uint16(kind))
	binary.LittleEndian.PutUint32(record[4:8], uint32(pid))
	copy(record[8:40], line)
	copy(record[44:76], user)
	copy(record[76:332], host)
	binary.LittleEndian.PutUint32(record[340:344], uint32(since))
	return record
}

func TestParseUtmpKeepsOnlyUserSessions(t *testing.T) {
	content := append(utmpRecord(2, 0, "~", "reboot", "", 100), utmpRecord(7, 4321, "pts/0", "alice", "185.199.108.153", 1700000000)...)
	content = append(content, utmpRecord(8, 99, "pts/1", "dead", "", 5)...)
	local := utmpRecord(7, 55, "tty1", "bob", "", 1700000100)
	content = append(content, local...)

	sessions := parseUtmp(content)
	if len(sessions) != 2 {
		t.Fatalf("got %+v", sessions)
	}
	if sessions[0].User != "alice" || sessions[0].RemoteIP != "185.199.108.153" || sessions[0].PID != 4321 || sessions[0].TTY != "pts/0" {
		t.Fatalf("bad session %+v", sessions[0])
	}
	if sessions[1].RemoteIP != "" {
		t.Fatalf("local login got an address: %+v", sessions[1])
	}
}

type activityHarness struct {
	t        *testing.T
	dir      string
	sensor   *ActivitySensor
	out      chan Record
	now      time.Time
	sessions []Session
}

func newActivityHarness(t *testing.T) *activityHarness {
	t.Helper()
	dir := t.TempDir()

	h := &activityHarness{t: t, dir: dir, out: make(chan Record, 1000), now: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}

	home := filepath.Join(dir, "home/alice")
	must(t, os.MkdirAll(filepath.Join(home, ".ssh"), 0o700))
	must(t, os.MkdirAll(filepath.Join(dir, "etc/cron.d"), 0o755))
	must(t, os.MkdirAll(filepath.Join(dir, "etc/sudoers.d"), 0o755))
	must(t, os.MkdirAll(filepath.Join(dir, "www"), 0o755))

	h.write("etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::"+home+":/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n")
	h.write("etc/group", "root:x:0:\nsudo:x:27:alice\nusers:x:100:\n")
	h.write("etc/sudoers", "# main\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n")
	h.write("home/alice/.ssh/authorized_keys", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEiD8zD/B/CoDuUMSxW/WdPrzguas1fdsUImO76hkAQN ops@laptop\n")
	h.write("etc/cron.d/backup", "0 3 * * * root /usr/local/bin/backup\n")
	h.write("etc/sshd_config", "PermitRootLogin no\nPasswordAuthentication no\n")
	h.write("www/index.php", "<?php echo 'hello';\n")

	sensor := NewActivitySensor(h.out, LoadState(t.TempDir()), NewStatus(), nil)
	sensor.Now = func() time.Time { return h.now }
	sensor.Paths = AccountPaths{
		Passwd: filepath.Join(dir, "etc/passwd"), Group: filepath.Join(dir, "etc/group"),
		Sudoers: filepath.Join(dir, "etc/sudoers"), SudoersD: filepath.Join(dir, "etc/sudoers.d"),
	}
	sensor.Sessions = func() ([]Session, error) { return h.sessions, nil }
	sensor.Specs = func(homes []string) []WatchSpec {
		return []WatchSpec{
			{Category: "cron", Kind: "persistence", Snippet: true, Globs: []string{filepath.Join(dir, "etc/cron.d/*")}},
			{Category: "sshd", Kind: "integrity", Snippet: true, Globs: []string{filepath.Join(dir, "etc/sshd_config")}},
			{Category: "web", Kind: "web", Snippet: true, Exts: webExtensions, Roots: []string{filepath.Join(dir, "www")}},
		}
	}
	h.sensor = sensor

	return h
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (h *activityHarness) write(rel, content string) {
	h.t.Helper()
	path := filepath.Join(h.dir, rel)
	must(h.t, os.MkdirAll(filepath.Dir(path), 0o755))
	must(h.t, os.WriteFile(path, []byte(content), 0o644))
}

// scan advances the clock past every schedule and scans once.
func (h *activityHarness) scan() []Record {
	h.now = h.now.Add(10 * time.Minute)
	h.sensor.Scan()

	var records []Record
	for {
		select {
		case record := <-h.out:
			records = append(records, record)
		default:
			return records
		}
	}
}

func find(records []Record, kind, field, value string) *Record {
	for index := range records {
		if records[index].Type == kind && records[index].Data[field] == value {
			return &records[index]
		}
	}
	return nil
}

func TestActivityFirstScanLearnsSilently(t *testing.T) {
	h := newActivityHarness(t)
	h.sessions = []Session{{User: "alice", TTY: "pts/0", RemoteIP: "10.0.0.5", PID: 10, Since: 1}}

	if got := h.scan(); len(got) != 0 {
		t.Fatalf("existing state reported as new: %+v", got)
	}
	if got := h.scan(); len(got) != 0 {
		t.Fatalf("unchanged state reported: %+v", got)
	}

	sessions, coverage := h.sensor.Status.Activity()
	if len(sessions) != 1 || coverage["accounts"] != "full" || coverage["ssh_keys"] != "full" {
		t.Fatalf("status %v %v", sessions, coverage)
	}
}

func TestActivityNewAccountsAndAdminRights(t *testing.T) {
	h := newActivityHarness(t)
	h.scan()

	h.write("etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/h/alice:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n"+
		"svc:x:1001:1001::/home/svc:/bin/bash\ntoor:x:0:0::/root:/bin/bash\n")
	h.write("etc/group", "root:x:0:\nsudo:x:27:alice,svc\nusers:x:100:\n")
	h.write("etc/sudoers.d/svc", "svc ALL=(ALL) NOPASSWD: ALL\n")

	got := h.scan()

	if find(got, "account_change", "change", "user_added") == nil || find(got, "account_change", "user", "svc") == nil {
		t.Fatalf("new user missing: %+v", got)
	}
	if r := find(got, "account_change", "change", "root_account_added"); r == nil || r.Data["user"] != "toor" {
		t.Fatalf("second root account missing: %+v", got)
	}
	if r := find(got, "account_change", "change", "admin_group_member_added"); r == nil || r.Data["group"] != "sudo" || r.Data["user"] != "svc" {
		t.Fatalf("sudo group change missing: %+v", got)
	}
	if r := find(got, "account_change", "change", "sudoers_changed"); r == nil || !strings.Contains(r.Data["rules"].(string), "NOPASSWD: ALL") {
		t.Fatalf("sudoers change missing: %+v", got)
	}
}

func TestActivityShellEnabledAndUserRemoved(t *testing.T) {
	h := newActivityHarness(t)
	h.scan()

	h.write("etc/passwd", "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/bin/bash\n")
	got := h.scan()

	if r := find(got, "account_change", "change", "shell_enabled"); r == nil || r.Data["user"] != "daemon" {
		t.Fatalf("shell enabled missing: %+v", got)
	}
	if find(got, "account_change", "change", "user_removed") == nil {
		t.Fatalf("removal missing: %+v", got)
	}
}

func TestActivitySSHKeyAddedAndRemoved(t *testing.T) {
	h := newActivityHarness(t)
	h.scan()

	h.write("home/alice/.ssh/authorized_keys",
		"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEiD8zD/B/CoDuUMSxW/WdPrzguas1fdsUImO76hkAQN ops@laptop\n"+
			"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq8Rr3QZ2Zx9xvH1Q6mB8m3kqk0o9bX1hY4YpXg7dZk attacker@evil\n")
	got := h.scan()

	r := find(got, "ssh_key_change", "change", "key_added")
	if r == nil || r.Data["user"] != "alice" || r.Data["comment"] != "attacker@evil" {
		t.Fatalf("key add missing: %+v", got)
	}
	if _, leaked := r.Data["key"]; leaked || strings.Contains(strings.Join(mapStrings(r.Data), " "), "AAAAC3") {
		t.Fatal("public key material must not leave the server")
	}

	h.write("home/alice/.ssh/authorized_keys", "")
	if find(h.scan(), "ssh_key_change", "change", "key_removed") == nil {
		t.Fatal("key removal missing")
	}
}

func mapStrings(data map[string]any) []string {
	var out []string
	for _, value := range data {
		if text, ok := value.(string); ok {
			out = append(out, text)
		}
	}
	return out
}

func TestActivitySessionsOpenAndClose(t *testing.T) {
	h := newActivityHarness(t)
	h.scan()

	h.sessions = []Session{{User: "root", TTY: "pts/1", RemoteIP: "185.199.108.153", Host: "185.199.108.153", PID: 77, Since: 1700000000}}
	got := h.scan()
	r := find(got, "login_session", "state", "opened")
	if r == nil || r.Data["user"] != "root" || r.Data["remote_ip"] != "185.199.108.153" {
		t.Fatalf("login missing: %+v", got)
	}

	h.sessions = nil
	if find(h.scan(), "login_session", "state", "closed") == nil {
		t.Fatal("logout missing")
	}
}

func TestActivityScheduledJobsAndConfigChanges(t *testing.T) {
	h := newActivityHarness(t)
	h.scan()

	h.write("etc/cron.d/update", cronDownloadAndRun+"\n")
	h.write("etc/sshd_config", "# comment\nPermitRootLogin yes\nPasswordAuthentication yes\n")
	got := h.scan()

	job := find(got, "persistence_change", "change", "added")
	if job == nil || job.Data["category"] != "cron" || !strings.Contains(job.Data["snippet"].(string), "curl") {
		t.Fatalf("cron job missing: %+v", got)
	}

	ssh := find(got, "file_integrity_change", "category", "sshd")
	if ssh == nil || ssh.Data["change"] != "modified" || ssh.Data["old_sha256"] == "" {
		t.Fatalf("sshd change missing: %+v", got)
	}
	if strings.Contains(ssh.Data["snippet"].(string), "# comment") {
		t.Fatal("comments should be left out of the excerpt")
	}

	h.write("etc/cron.d/update", "")
	os.Remove(filepath.Join(h.dir, "etc/cron.d/update"))
	if r := find(h.scan(), "persistence_change", "change", "removed"); r == nil {
		t.Fatal("removed job missing")
	}
}

func TestActivityNewWebScriptReportedButNotImages(t *testing.T) {
	h := newActivityHarness(t)
	h.scan()

	h.write("www/uploads/cmd.php", webShellRunsQueryCommand)
	h.write("www/uploads/photo.jpg", "not a script")
	got := h.scan()

	r := find(got, "file_integrity_change", "path", filepath.Join(h.dir, "www/uploads/cmd.php"))
	if r == nil || r.Data["category"] != "web" || r.Data["change"] != "added" || !strings.Contains(r.Data["snippet"].(string), "system(") {
		t.Fatalf("web script missing: %+v", got)
	}
	if find(got, "file_integrity_change", "path", filepath.Join(h.dir, "www/uploads/photo.jpg")) != nil {
		t.Fatal("image reported")
	}
}

func TestActivitySecretsRemovedFromExcerpts(t *testing.T) {
	h := newActivityHarness(t)
	h.scan()

	h.write("etc/cron.d/job", "* * * * * root mysql --password=hunter2 -e 'x'\n")
	got := h.scan()

	job := find(got, "persistence_change", "category", "cron")
	if job == nil || strings.Contains(job.Data["snippet"].(string), "hunter2") {
		t.Fatalf("secret leaked or job missing: %+v", got)
	}
}

func TestActivityUnreadableFilesAreReportedAsAGap(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can read everything")
	}

	h := newActivityHarness(t)
	must(t, os.Chmod(filepath.Join(h.dir, "home/alice/.ssh"), 0))
	t.Cleanup(func() { os.Chmod(filepath.Join(h.dir, "home/alice/.ssh"), 0o700) })

	h.scan()
	_, coverage := h.sensor.Status.Activity()

	if !strings.HasPrefix(coverage["ssh_keys"], "partial") {
		t.Fatalf("gap hidden: %v", coverage)
	}
}

func TestStateDiffFirstRunThenChanges(t *testing.T) {
	state := LoadState(t.TempDir())

	_, _, _, first := state.Diff("x", map[string]string{"a": "1"})
	if !first {
		t.Fatal("first call must learn")
	}

	added, changed, removed, first := state.Diff("x", map[string]string{"a": "2", "b": "1"})
	if first || len(added) != 1 || len(changed) != 1 || len(removed) != 0 {
		t.Fatalf("%v %v %v", added, changed, removed)
	}

	_, _, removed, _ = state.Diff("x", map[string]string{"b": "1"})
	if len(removed) != 1 || removed[0] != "a" {
		t.Fatalf("removed %v", removed)
	}

	if err := state.Save(); err != nil {
		t.Fatal(err)
	}
}

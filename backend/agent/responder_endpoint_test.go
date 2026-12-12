//go:build !windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---- doubles -------------------------------------------------------------

func writeProgram(t *testing.T, path, content string) string {
	t.Helper()
	must(t, os.MkdirAll(filepath.Dir(path), 0o755))
	must(t, os.WriteFile(path, []byte(content), 0o755))
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// processes fakes the process table: pid -> program path.
func (g *responderRig) processes(table map[int]string) {
	g.responder.ProcessExecutable = func(pid int) (string, string, error) {
		path, found := table[pid]
		if !found {
			return "", "", os.ErrNotExist
		}
		return path, path, nil
	}
	g.responder.ProcessList = func() []int {
		var pids []int
		for pid := range table {
			pids = append(pids, pid)
		}
		return pids
	}
	g.responder.ForceKill = func(pid int) error {
		g.killed = append(g.killed, pid)
		delete(table, pid)
		return nil
	}
}

type fakeRegistry struct {
	values map[string]regValue // root\key\name (lower case) -> value
	writes []string
}

type regValue struct {
	kind uint32
	data []byte
}

func registryID(root, key, name string) string {
	return strings.ToLower(root + `\` + key + `\` + name)
}

func (f *fakeRegistry) Read(root, key, name string) (uint32, []byte, error) {
	value, found := f.values[registryID(root, key, name)]
	if !found {
		return 0, nil, os.ErrNotExist
	}
	return value.kind, value.data, nil
}

func (f *fakeRegistry) Write(root, key, name string, kind uint32, data []byte) error {
	f.values[registryID(root, key, name)] = regValue{kind, data}
	f.writes = append(f.writes, registryID(root, key, name))
	return nil
}

func (f *fakeRegistry) Delete(root, key, name string) error {
	delete(f.values, registryID(root, key, name))
	return nil
}

// windowsRig is the same helper with Windows behaviour switched on and the
// Windows parts (registry, task folder, sc.exe, schtasks.exe) faked.
func windowsRig(t *testing.T) (*responderRig, *fakeRegistry) {
	g := newRig(t)
	registry := &fakeRegistry{values: map[string]regValue{}}
	g.responder.Windows = true
	g.responder.Registry = registry
	g.responder.SystemRoot = filepath.Join(g.dir, "Windows")
	g.responder.TasksDir = filepath.Join(g.dir, "Windows", "System32", "Tasks")
	g.responder.ProtectedDirs = []string{g.responder.SystemRoot}
	g.responder.AllowedDirs = []string{filepath.Join(g.responder.SystemRoot, "Temp")}
	return g, registry
}

type isolatingFirewall struct {
	*fakeFirewall
	allowed  []string
	state    string
	released []string
	fail     bool
}

func (f *isolatingFirewall) Isolate(allow []*net.IPNet) (string, error) {
	if f.fail {
		return "", errors.New("boom")
	}
	f.allowed = nil
	for _, network := range allow {
		f.allowed = append(f.allowed, network.String())
	}
	return f.state, nil
}

func (f *isolatingFirewall) Release(state string) error {
	f.released = append(f.released, state)
	return nil
}

var (
	_ Isolator = (*netshFirewall)(nil)
	_ Isolator = (*iptablesFirewall)(nil)
	_ Isolator = (*nftFirewall)(nil)
)

// ---- ending a program ----------------------------------------------------

func TestKillEndsOnlyTheProgramFromTheAlert(t *testing.T) {
	g := newRig(t)
	malware := filepath.Join(g.dir, "tmp", "x.bin")
	fingerprint := writeProgram(t, malware, "evil")
	g.processes(map[int]string{4242: malware})

	result := g.do("kill_process", map[string]any{"pid": 4242, "sha256": fingerprint})
	if result.Outcome != "ok" || len(g.killed) != 1 || g.killed[0] != 4242 {
		t.Fatalf("not ended: %+v killed=%v", result, g.killed)
	}
}

func TestKillRefusesAReusedProcessID(t *testing.T) {
	g := newRig(t)
	editor := filepath.Join(g.dir, "usr", "local", "editor")
	writeProgram(t, editor, "an innocent editor")
	g.processes(map[int]string{4242: editor})

	other := sha256.Sum256([]byte("evil"))
	result := g.do("kill_process", map[string]any{"pid": 4242, "sha256": hex.EncodeToString(other[:])})
	if result.Outcome != "refused" || len(g.killed) != 0 {
		t.Fatalf("ended the wrong program: %+v", result)
	}

	byPath := g.do("kill_process", map[string]any{"pid": 4242, "path": "/tmp/evil"})
	if byPath.Outcome != "refused" || len(g.killed) != 0 {
		t.Fatalf("ended the wrong program by path: %+v", byPath)
	}
}

func TestKillNeedsMoreThanAProcessID(t *testing.T) {
	g := newRig(t)
	g.processes(map[int]string{4242: "/tmp/x"})

	if result := g.do("kill_process", map[string]any{"pid": 4242}); result.Outcome != "refused" {
		t.Fatalf("a bare PID was accepted: %+v", result)
	}
	if result := g.do("kill_process", map[string]any{"pid": 4242, "sha256": "not-a-hash"}); result.Outcome != "refused" {
		t.Fatalf("a malformed fingerprint was accepted: %+v", result)
	}
}

func TestKillNeverTouchesSystemOrSecurityPrograms(t *testing.T) {
	g := newRig(t)
	systemd := filepath.Join(g.dir, "lib", "systemd", "systemd")
	fingerprint := writeProgram(t, systemd, "init")
	g.processes(map[int]string{1: systemd, 900: systemd, os.Getpid(): systemd})

	for _, pid := range []int{1, 900, os.Getpid()} {
		if result := g.do("kill_process", map[string]any{"pid": pid, "sha256": fingerprint}); result.Outcome != "refused" {
			t.Fatalf("pid %d was not protected: %+v", pid, result)
		}
	}
	if len(g.killed) != 0 {
		t.Fatalf("killed %v", g.killed)
	}
}

func TestWindowsCriticalProgramsAreProtectedOnlyWhereWindowsKeepsThem(t *testing.T) {
	g, _ := windowsRig(t)

	real := filepath.Join(g.responder.SystemRoot, "System32", "svchost.exe")
	fake := filepath.Join(g.dir, "Users", "Public", "svchost.exe")
	realSum := writeProgram(t, real, "microsoft")
	fakeSum := writeProgram(t, fake, "malware")
	g.processes(map[int]string{800: real, 801: fake})

	if result := g.do("kill_process", map[string]any{"pid": 800, "sha256": realSum}); result.Outcome != "refused" {
		t.Fatalf("Windows' svchost was not protected: %+v", result)
	}
	if result := g.do("kill_process", map[string]any{"pid": 801, "sha256": fakeSum}); result.Outcome != "ok" {
		t.Fatalf("a fake svchost in Public was protected: %+v", result)
	}
	// Security software is protected wherever it is installed.
	defender := filepath.Join(g.dir, "ProgramData", "MsMpEng.exe")
	defenderSum := writeProgram(t, defender, "defender")
	g.processes(map[int]string{802: defender})
	if result := g.do("kill_process", map[string]any{"pid": 802, "sha256": defenderSum}); result.Outcome != "refused" {
		t.Fatalf("Defender was not protected: %+v", result)
	}
}

func TestKillAllInstancesFindsCopiesByFingerprint(t *testing.T) {
	g := newRig(t)
	first := filepath.Join(g.dir, "tmp", "a.bin")
	copied := filepath.Join(g.dir, "home", "alice", ".cache", "b.bin")
	innocent := filepath.Join(g.dir, "usr", "local", "bin", "tool")
	fingerprint := writeProgram(t, first, "evil")
	writeProgram(t, copied, "evil")
	writeProgram(t, innocent, "fine")
	g.processes(map[int]string{100: first, 101: copied, 102: innocent})

	result := g.do("kill_process", map[string]any{"pid": 100, "sha256": fingerprint, "all_instances": true})
	if result.Outcome != "ok" || len(g.killed) != 2 {
		t.Fatalf("copies not ended: %+v killed=%v", result, g.killed)
	}
	for _, pid := range g.killed {
		if pid == 102 {
			t.Fatal("ended an unrelated program")
		}
	}
}

func TestKillOfAProgramAlreadyGoneIsNotAnError(t *testing.T) {
	g := newRig(t)
	g.processes(map[int]string{})

	sum := sha256.Sum256([]byte("evil"))
	result := g.do("kill_process", map[string]any{"pid": 4242, "sha256": hex.EncodeToString(sum[:])})
	if result.Outcome != "ok" || !strings.Contains(result.Message, "no longer running") {
		t.Fatalf("unexpected: %+v", result)
	}
}

func TestKillInPracticeModeEndsNothing(t *testing.T) {
	g := newRig(t)
	malware := filepath.Join(g.dir, "tmp", "x.bin")
	fingerprint := writeProgram(t, malware, "evil")
	g.processes(map[int]string{4242: malware})

	result := g.do("kill_process", map[string]any{"pid": 4242, "sha256": fingerprint}, func(p map[string]any) { p["dry_run"] = true })
	if result.Outcome != "ok" || !strings.Contains(result.Message, "practice mode") || len(g.killed) != 0 {
		t.Fatalf("practice mode acted: %+v", result)
	}
}

// ---- quarantine ------------------------------------------------------------

func TestQuarantineMovesTheFileAndRestoreBringsItBack(t *testing.T) {
	g := newRig(t)
	malware := filepath.Join(g.dir, "tmp", "payload.exe")
	fingerprint := writeProgram(t, malware, "evil")

	envelope := g.command("quarantine_file", map[string]any{"path": malware, "sha256": fingerprint})
	result := g.responder.Execute(envelope)
	if result.Outcome != "ok" {
		t.Fatalf("not quarantined: %+v", result)
	}
	if _, err := os.Stat(malware); !os.IsNotExist(err) {
		t.Fatal("the file is still in place")
	}

	stored := filepath.Join(g.responder.QuarantineDir, commandIDOf(t, envelope)+".quarantine")
	info, err := os.Stat(stored)
	must(t, err)
	if info.Mode().Perm()&0o111 != 0 {
		t.Fatalf("a quarantined file is still executable: %v", info.Mode())
	}

	// The journal survives a restart, so the file can still be restored.
	g.responder = g.restart()
	restored := g.do("restore_file", map[string]any{"quarantine_id": commandIDOf(t, envelope)})
	if restored.Outcome != "ok" {
		t.Fatalf("not restored: %+v", restored)
	}
	content, err := os.ReadFile(malware)
	must(t, err)
	if string(content) != "evil" {
		t.Fatalf("restored content differs: %q", content)
	}
	if info, _ := os.Stat(malware); info.Mode().Perm() != 0o755 {
		t.Fatalf("original permissions not restored: %v", info.Mode())
	}
}

func commandIDOf(t *testing.T, envelope Envelope) string {
	t.Helper()
	start := strings.Index(envelope.Signed, `"id":"`) + len(`"id":"`)
	return envelope.Signed[start : start+32]
}

func TestQuarantineLeavesAChangedFileAlone(t *testing.T) {
	g := newRig(t)
	path := filepath.Join(g.dir, "tmp", "payload.exe")
	writeProgram(t, path, "now a different file")
	other := sha256.Sum256([]byte("evil"))

	result := g.do("quarantine_file", map[string]any{"path": path, "sha256": hex.EncodeToString(other[:])})
	if result.Outcome != "refused" {
		t.Fatalf("moved a file that changed: %+v", result)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("the file was moved anyway")
	}
}

func TestQuarantineRefusesSystemFilesLinksAndMissingFingerprints(t *testing.T) {
	g := newRig(t)
	system := filepath.Join(g.dir, "usr", "bin", "ls")
	systemSum := writeProgram(t, system, "ls")
	g.responder.ProtectedDirs = []string{filepath.Join(g.dir, "usr", "bin")}

	if result := g.do("quarantine_file", map[string]any{"path": system, "sha256": systemSum}); result.Outcome != "refused" {
		t.Fatalf("moved a system file: %+v", result)
	}

	target := filepath.Join(g.dir, "tmp", "real")
	targetSum := writeProgram(t, target, "x")
	link := filepath.Join(g.dir, "tmp", "link")
	must(t, os.Symlink(target, link))
	if result := g.do("quarantine_file", map[string]any{"path": link, "sha256": targetSum}); result.Outcome != "refused" {
		t.Fatalf("followed a link: %+v", result)
	}

	if result := g.do("quarantine_file", map[string]any{"path": target}); result.Outcome != "refused" {
		t.Fatalf("moved a file without a fingerprint: %+v", result)
	}
	if result := g.do("quarantine_file", map[string]any{"path": "relative/path", "sha256": targetSum}); result.Outcome != "refused" {
		t.Fatalf("accepted a relative path: %+v", result)
	}
	// SEER's own files are never moved.
	own := filepath.Join(filepath.Dir(g.responder.Config.Journal), "journal.json")
	ownSum := writeProgram(t, own+".copy", "x")
	if result := g.do("quarantine_file", map[string]any{"path": own + ".copy", "sha256": ownSum}); result.Outcome != "refused" {
		t.Fatalf("moved SEER's own file: %+v", result)
	}
}

func TestRestoreNeverOverwritesANewFile(t *testing.T) {
	g := newRig(t)
	path := filepath.Join(g.dir, "tmp", "payload.exe")
	fingerprint := writeProgram(t, path, "evil")
	envelope := g.command("quarantine_file", map[string]any{"path": path, "sha256": fingerprint})
	g.responder.Execute(envelope)

	writeProgram(t, path, "the user's new file")
	result := g.do("restore_file", map[string]any{"quarantine_id": commandIDOf(t, envelope)})
	if result.Outcome != "refused" {
		t.Fatalf("overwrote a file: %+v", result)
	}
}

// ---- persistence -----------------------------------------------------------

const runKeyPath = `HKLM\Software\Microsoft\Windows\CurrentVersion\Run\Updater`

func TestAutorunIsRemovedWithABackupAndRestoredExactly(t *testing.T) {
	g, registry := windowsRig(t)
	original := regValue{1, utf16Bytes(`C:\Users\Public\upd.exe`, false)}
	registry.values[registryID("HKLM", `Software\Microsoft\Windows\CurrentVersion\Run`, "Updater")] = original

	envelope := g.command("remove_persistence", map[string]any{"category": "registry_autorun", "path": runKeyPath})
	result := g.responder.Execute(envelope)
	if result.Outcome != "ok" || len(registry.values) != 0 {
		t.Fatalf("not removed: %+v %v", result, registry.values)
	}

	restored := g.do("restore_persistence", map[string]any{"backup_id": commandIDOf(t, envelope)})
	if restored.Outcome != "ok" {
		t.Fatalf("not restored: %+v", restored)
	}
	back := registry.values[registryID("HKLM", `Software\Microsoft\Windows\CurrentVersion\Run`, "Updater")]
	if back.kind != original.kind || string(back.data) != string(original.data) {
		t.Fatalf("restored value differs: %+v", back)
	}
}

func TestWindowsValuesThatMustExistAreResetNotDeleted(t *testing.T) {
	g, registry := windowsRig(t)
	key := `Software\Microsoft\Windows NT\CurrentVersion\Winlogon`
	registry.values[registryID("HKLM", key, "Userinit")] = regValue{1, utf16Bytes(`C:\Windows\system32\userinit.exe,C:\evil.exe`, false)}

	result := g.do("remove_persistence", map[string]any{"category": "registry_autorun", "path": `HKLM\` + key + `\Userinit`})
	if result.Outcome != "ok" {
		t.Fatalf("not reset: %+v", result)
	}
	value, found := registry.values[registryID("HKLM", key, "Userinit")]
	if !found {
		t.Fatal("Userinit was deleted: nobody could sign in")
	}
	want := utf16Bytes(g.responder.SystemRoot+`\system32\userinit.exe,`, false)
	if string(value.data) != string(want) {
		t.Fatalf("Userinit not reset to the default: %q", value.data)
	}
}

func TestOnlyWatchedAutorunLocationsMayBeChanged(t *testing.T) {
	g, registry := windowsRig(t)
	registry.values[registryID("HKLM", `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`, "Hostname")] = regValue{1, nil}

	for _, path := range []string{
		`HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Hostname`,
		`HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\DefaultPassword`,
		`HKU\not-a-sid\Software\Microsoft\Windows\CurrentVersion\Run\x`,
		`HKCU\Software\Microsoft\Windows\CurrentVersion\Run\x`,
	} {
		if result := g.do("remove_persistence", map[string]any{"category": "registry_autorun", "path": path}); result.Outcome != "refused" {
			t.Fatalf("%s was allowed: %+v", path, result)
		}
	}
}

func TestAutorunValueParsing(t *testing.T) {
	cases := map[string]bool{
		`HKLM\Software\Microsoft\Windows\CurrentVersion\Run\OneDrive`:                                         true,
		`HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce\x`:                                true,
		`HKU\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Run\x`:                             true,
		`HKU\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell`:                 true,
		`HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe\Debugger`:   true,
		`HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe\GlobalFlag`: false,
		`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\BootExecute`:                                   true,
		`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations`:                   false,
		`HKU\S-1-5-18\Software\Microsoft\Windows\CurrentVersion\Run\x`:                                        false,
		`HKLM\Software\Microsoft\Windows\CurrentVersion\Run`:                                                  false,
	}
	for path, want := range cases {
		if _, _, _, got := autorunValue(path); got != want {
			t.Errorf("%s: allowed=%v, want %v", path, got, want)
		}
	}
}

func TestServiceIsDisabledNotDeletedAndRestoredToItsStartSetting(t *testing.T) {
	g, registry := windowsRig(t)
	registry.values[registryID("HKLM", `SYSTEM\CurrentControlSet\Services\EvilSvc`, "Start")] = regValue{4, []byte{2, 0, 0, 0}}

	envelope := g.command("remove_persistence", map[string]any{"category": "windows_service", "path": `HKLM\SYSTEM\CurrentControlSet\Services\EvilSvc`})
	result := g.responder.Execute(envelope)
	if result.Outcome != "ok" || g.run.count("sc.exe stop EvilSvc") != 1 || g.run.count("sc.exe config EvilSvc start= disabled") != 1 {
		t.Fatalf("not disabled: %+v %v", result, g.run.calls)
	}

	restored := g.do("restore_persistence", map[string]any{"backup_id": commandIDOf(t, envelope)})
	if restored.Outcome != "ok" || g.run.count("sc.exe config EvilSvc start= auto") != 1 || g.run.count("sc.exe start EvilSvc") != 1 {
		t.Fatalf("not restored: %+v %v", restored, g.run.calls)
	}
}

func TestEssentialServicesAreNeverDisabled(t *testing.T) {
	g, registry := windowsRig(t)
	for _, name := range []string{"WinDefend", "SeerAgent", "EventLog"} {
		registry.values[registryID("HKLM", `SYSTEM\CurrentControlSet\Services\`+name, "Start")] = regValue{4, []byte{2, 0, 0, 0}}
		result := g.do("remove_persistence", map[string]any{"category": "windows_service", "path": `HKLM\SYSTEM\CurrentControlSet\Services\` + name})
		if result.Outcome != "refused" {
			t.Fatalf("%s was disabled: %+v", name, result)
		}
	}
	if g.run.count("sc.exe") != 0 {
		t.Fatalf("sc.exe ran: %v", g.run.calls)
	}
}

func TestScheduledTaskIsSavedDeletedAndRecreated(t *testing.T) {
	g, _ := windowsRig(t)
	definition := "\xff\xfe<\x00T\x00a\x00s\x00k\x00/\x00>\x00"
	must(t, os.MkdirAll(filepath.Join(g.responder.TasksDir, "Updates"), 0o755))
	must(t, os.WriteFile(filepath.Join(g.responder.TasksDir, "Updates", "Check"), []byte(definition), 0o644))

	envelope := g.command("remove_persistence", map[string]any{"category": "scheduled_task", "path": `\Updates\Check`})
	result := g.responder.Execute(envelope)
	if result.Outcome != "ok" || g.run.count(`schtasks.exe /Delete /TN \Updates\Check /F`) != 1 {
		t.Fatalf("not deleted: %+v %v", result, g.run.calls)
	}

	restored := g.do("restore_persistence", map[string]any{"backup_id": commandIDOf(t, envelope)})
	if restored.Outcome != "ok" || g.run.count(`schtasks.exe /Create /TN \Updates\Check /XML`) != 1 {
		t.Fatalf("not recreated: %+v %v", restored, g.run.calls)
	}
}

func TestWindowsOwnTasksAndPathTricksAreRefused(t *testing.T) {
	g, _ := windowsRig(t)
	for _, name := range []string{`\Microsoft\Windows\Defrag\ScheduledDefrag`, `\..\..\evil`, `Updates\Check`, `\a:b`} {
		if result := g.do("remove_persistence", map[string]any{"category": "scheduled_task", "path": name}); result.Outcome != "refused" {
			t.Fatalf("%s was accepted: %+v", name, result)
		}
	}
}

func TestStartupItemIsQuarantinedAndRestored(t *testing.T) {
	g, _ := windowsRig(t)
	item := filepath.Join(g.dir, "Users", "alice", "Startup", "evil.lnk")
	writeProgram(t, item, "shortcut")

	envelope := g.command("remove_persistence", map[string]any{"category": "startup_folder", "path": item})
	if result := g.responder.Execute(envelope); result.Outcome != "ok" {
		t.Fatalf("not removed: %+v", result)
	}
	if _, err := os.Stat(item); !os.IsNotExist(err) {
		t.Fatal("still in the Startup folder")
	}
	if result := g.do("restore_persistence", map[string]any{"backup_id": commandIDOf(t, envelope)}); result.Outcome != "ok" {
		t.Fatalf("not restored: %+v", result)
	}
	if _, err := os.Stat(item); err != nil {
		t.Fatal("not back in the Startup folder")
	}
}

func TestHostsFileIsLeftForAPerson(t *testing.T) {
	g, _ := windowsRig(t)
	if result := g.do("remove_persistence", map[string]any{"category": "hosts", "path": `C:\Windows\System32\drivers\etc\hosts`}); result.Outcome != "refused" {
		t.Fatalf("hosts file was changed: %+v", result)
	}
}

// ---- isolation -------------------------------------------------------------

func isolatingRig(t *testing.T) (*responderRig, *isolatingFirewall) {
	g := newRig(t)
	firewall := &isolatingFirewall{fakeFirewall: newFakeFirewall()}
	g.responder.Firewall = firewall
	g.responder.DNSServers = func() []net.IP { return []net.IP{net.ParseIP("10.0.0.53")} }
	return g, firewall
}

func TestIsolationKeepsSEERDNSAndTheGatewayReachable(t *testing.T) {
	g, firewall := isolatingRig(t)

	result := g.do("isolate_host", map[string]any{"duration_seconds": 3600})
	if result.Outcome != "ok" || !g.responder.Status().Isolated {
		t.Fatalf("not isolated: %+v", result)
	}

	allowed := strings.Join(firewall.allowed, " ")
	for _, want := range []string{"192.0.2.200/32", "10.0.0.53/32", "10.0.0.1/32", "203.0.113.0/24"} {
		if !strings.Contains(allowed, want) {
			t.Fatalf("%s not kept reachable: %s", want, allowed)
		}
	}
}

func TestIsolationIsRefusedWhenSEERCannotBeFound(t *testing.T) {
	g, _ := isolatingRig(t)
	g.responder.ServerIPs = func() []net.IP { return nil }

	if result := g.do("isolate_host", map[string]any{}); result.Outcome != "refused" || g.responder.Status().Isolated {
		t.Fatalf("isolated without a way back: %+v", result)
	}
}

func TestIsolationLiftsItselfAndSEERIsTold(t *testing.T) {
	g, firewall := isolatingRig(t)
	firewall.state = "Public"
	g.do("isolate_host", map[string]any{"duration_seconds": 600})

	g.now = g.now.Add(11 * time.Minute)
	g.responder.Expire()

	if g.responder.Status().Isolated || len(firewall.released) != 1 || firewall.released[0] != "Public" {
		t.Fatalf("isolation not lifted: %v", firewall.released)
	}
	notes := g.responder.Notes()
	if len(notes) != 1 || !strings.Contains(notes[0].Message, "isolation expired") {
		t.Fatalf("SEER not told: %+v", notes)
	}
}

func TestReleaseAndTheKillSwitchEndIsolation(t *testing.T) {
	g, firewall := isolatingRig(t)
	g.do("isolate_host", map[string]any{})
	if result := g.do("release_host", map[string]any{}); result.Outcome != "ok" || g.responder.Status().Isolated {
		t.Fatalf("not released: %+v", result)
	}

	g.do("isolate_host", map[string]any{})
	if message := g.responder.Reset(); !strings.Contains(message, "isolation") || g.responder.Status().Isolated {
		t.Fatalf("kill switch left the machine isolated: %s", message)
	}
	if len(firewall.released) != 2 {
		t.Fatalf("released %d times", len(firewall.released))
	}
}

func TestExtendingIsolationRemembersWhatToUndo(t *testing.T) {
	g, firewall := isolatingRig(t)
	firewall.state = "Public"
	g.do("isolate_host", map[string]any{})
	firewall.state = "" // already switched on the second time
	g.do("isolate_host", map[string]any{})

	g.do("release_host", map[string]any{})
	if firewall.released[0] != "Public" {
		t.Fatalf("forgot which profiles to switch off again: %v", firewall.released)
	}
}

func TestIsolationFailureLeavesNothingRecorded(t *testing.T) {
	g, firewall := isolatingRig(t)
	firewall.fail = true
	if result := g.do("isolate_host", map[string]any{}); result.Outcome != "failed" || g.responder.Status().Isolated {
		t.Fatalf("unexpected: %+v", result)
	}
}

func TestAFirewallThatCannotIsolateSaysSo(t *testing.T) {
	g := newRig(t) // fakeFirewall has no Isolate
	if result := g.do("isolate_host", map[string]any{}); result.Outcome != "refused" {
		t.Fatalf("unexpected: %+v", result)
	}
}

func TestComplementRangesCoverEverythingButTheAllowedAddresses(t *testing.T) {
	ranges := complementRanges(parseNets([]string{"10.0.0.1", "192.0.2.0/24"}), false)
	joined := strings.Join(ranges, ",")

	for _, want := range []string{
		"0.0.0.0-10.0.0.0",
		"10.0.0.2-126.255.255.255", // loopback 127/8 stays reachable
		"128.0.0.0-192.0.1.255",
		"192.0.3.0-255.255.255.254", // the DHCP broadcast stays reachable
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %s in %s", want, joined)
		}
	}
	if strings.Contains(joined, "10.0.0.1-") || strings.Contains(joined, "-10.0.0.1,") {
		t.Fatalf("an allowed address is blocked: %s", joined)
	}

	v6 := strings.Join(complementRanges(parseNets([]string{"2001:db8::5"}), true), ",")
	if !strings.Contains(v6, "2001:db8::4") || !strings.Contains(v6, "2001:db8::6-") || strings.Contains(v6, "fe80::-") {
		t.Fatalf("IPv6 ranges wrong: %s", v6)
	}
}

func TestNetshIsolationSwitchesOnOnlyTheProfilesThatWereOffAndPutsThemBack(t *testing.T) {
	run := &scriptedRunner{output: map[string]string{"ForEach-Object": "Public"}}
	firewall := &netshFirewall{run: run}

	state, err := firewall.Isolate(parseNets([]string{"192.0.2.200"}))
	must(t, err)
	if state != "Public" {
		t.Fatalf("state %q", state)
	}

	joined := strings.Join(run.calls, "\n")
	for _, want := range []string{
		"Set-NetFirewallProfile -Profile Public -Enabled True",
		"name=SEER-ISOLATE-IN dir=in action=block remoteip=",
		"name=SEER-ISOLATE-OUT dir=out action=block remoteip=",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "192.0.2.200-") || strings.Contains(joined, "-192.0.2.200,") {
		t.Fatalf("SEER's address is blocked:\n%s", joined)
	}

	run.calls = nil
	must(t, firewall.Release(state))
	joined = strings.Join(run.calls, "\n")
	if !strings.Contains(joined, "Set-NetFirewallProfile -Profile Public -Enabled False") || !strings.Contains(joined, "delete rule name=SEER-ISOLATE-OUT") {
		t.Fatalf("release incomplete:\n%s", joined)
	}
}

func TestNetshIsolationIgnoresProfileNamesItDoesNotKnow(t *testing.T) {
	run := &scriptedRunner{output: map[string]string{"ForEach-Object": "Public; Remove-Item C:\\"}}
	firewall := &netshFirewall{run: run}

	state, err := firewall.Isolate(parseNets([]string{"192.0.2.200"}))
	must(t, err)
	if state != "" || strings.Contains(strings.Join(run.calls, "\n"), "Remove-Item") {
		t.Fatalf("passed on untrusted text: %q %v", state, run.calls)
	}
}

func TestIptablesIsolationAllowsListedAddressesThenDrops(t *testing.T) {
	run := &scriptedRunner{output: map[string]string{}}
	firewall := &iptablesFirewall{run: run}

	_, err := firewall.Isolate(parseNets([]string{"192.0.2.200"}))
	must(t, err)

	joined := strings.Join(run.calls, "\n")
	allow := strings.Index(joined, "iptables -w -A SEER-ISOLATE-OUT -d 192.0.2.200/32 -j RETURN")
	drop := strings.Index(joined, "iptables -w -A SEER-ISOLATE-OUT -j DROP")
	if allow < 0 || drop < 0 || allow > drop {
		t.Fatalf("SEER not allowed before the drop:\n%s", joined)
	}
	if !strings.Contains(joined, "ip6tables -w -A SEER-ISOLATE-IN -s fe80::/10 -j RETURN") {
		t.Fatalf("IPv6 neighbour discovery would break:\n%s", joined)
	}
	for _, call := range run.calls {
		if strings.Contains(call, "-P ") || strings.Contains(call, "-F INPUT") {
			t.Fatalf("touched chains that are not SEER's: %s", call)
		}
	}
}

func TestNftIsolationUsesItsOwnTable(t *testing.T) {
	run := &scriptedRunner{output: map[string]string{}}
	firewall := &nftFirewall{run: run}

	_, err := firewall.Isolate(parseNets([]string{"192.0.2.200"}))
	must(t, err)
	joined := strings.Join(run.calls, "\n")
	if !strings.Contains(joined, "nft add rule inet seer_isolate output ip daddr 192.0.2.200/32 accept") ||
		!strings.HasSuffix(strings.TrimSpace(joined), "nft add rule inet seer_isolate output drop") {
		t.Fatalf("unexpected rules:\n%s", joined)
	}

	run.calls = nil
	must(t, firewall.Release(""))
	if fmt.Sprint(run.calls) != "[nft delete table inet seer_isolate]" {
		t.Fatalf("release: %v", run.calls)
	}
}

func TestUnknownEndpointCategoriesAreRefused(t *testing.T) {
	g := newRig(t)
	if result := g.do("remove_persistence", map[string]any{"category": "kernel_driver", "path": "/x"}); result.Outcome != "refused" {
		t.Fatalf("unexpected: %+v", result)
	}
	if result := g.do("restore_persistence", map[string]any{"backup_id": "nope"}); result.Outcome != "refused" {
		t.Fatalf("unexpected: %+v", result)
	}
}

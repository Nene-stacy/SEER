package main

// Endpoint actions: what an EDR does after it has found something, the way
// Wazuh's active response and Microsoft Defender's "isolate", "stop and
// quarantine" and "remove persistence" do it.
//
//	kill_process         end a running program, but only the exact program
//	                     the alert was about (same fingerprint or path)
//	quarantine_file      move a file into a locked folder       (undo: restore_file)
//	remove_persistence   take out an autorun, task or service   (undo: restore_persistence)
//	isolate_host         cut the machine off from everything but SEER (undo: release_host)
//
// The same rules as the rest of the helper apply: every command is signed,
// single-use and bound to this device; nothing here runs a shell; and every
// change except ending a process keeps what it needs to be put back exactly
// as it was. The logic is plain Go over small replaceable functions, so the
// Windows behaviour is tested on Linux with fakes.

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type quarantineEntry struct {
	Original string      `json:"original"`
	Stored   string      `json:"stored"`
	SHA256   string      `json:"sha256"`
	Size     int64       `json:"size"`
	Mode     fs.FileMode `json:"mode"`
	Time     int64       `json:"time"`
}

// removalEntry is the backup of one removed persistence item.
type removalEntry struct {
	Kind     string `json:"kind"` // file, registry, service, task
	Category string `json:"category"`
	Path     string `json:"path"`
	Time     int64  `json:"time"`

	// registry
	Root    string `json:"root,omitempty"`
	Key     string `json:"key,omitempty"`
	Name    string `json:"name,omitempty"`
	RegType uint32 `json:"reg_type,omitempty"`
	RegData string `json:"reg_data,omitempty"` // base64
	// service
	Start int `json:"start,omitempty"`
	// task
	TaskXML string `json:"task_xml,omitempty"` // base64
}

type isolationEntry struct {
	Until   int64    `json:"until"`
	Command string   `json:"command"`
	State   string   `json:"state"`
	Allowed []string `json:"allowed"`
}

// registryEditor reads and changes one registry value. Only the Windows
// helper has one; root is "HKLM" or "HKU".
type registryEditor interface {
	Read(root, key, name string) (uint32, []byte, error) // os.ErrNotExist when missing
	Write(root, key, name string, kind uint32, data []byte) error
	Delete(root, key, name string) error
}

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

func okResult(format string, args ...any) CommandResult {
	return CommandResult{Outcome: "ok", Message: fmt.Sprintf(format, args...)}
}

func failResult(format string, args ...any) CommandResult {
	return CommandResult{Outcome: "failed", Message: fmt.Sprintf(format, args...)}
}

// samePath compares paths the way the operating system does.
func (r *Responder) samePath(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	if r.Windows {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// inside reports whether path is dir or anything below it.
func (r *Responder) inside(path, dir string) bool {
	if dir == "" {
		return false
	}
	path, dir = filepath.Clean(path), filepath.Clean(dir)
	if r.Windows {
		path, dir = strings.ToLower(path), strings.ToLower(dir)
	}
	return path == dir || strings.HasPrefix(path, strings.TrimSuffix(dir, string(os.PathSeparator))+string(os.PathSeparator))
}

func (r *Responder) isSelf(path string) bool {
	for _, own := range append([]string{r.QuarantineDir}, r.SelfPaths...) {
		if r.inside(path, own) {
			return true
		}
	}
	return false
}

// ---- ending a program ----------------------------------------------------

// Programs that keep Windows or Linux running. Ending one crashes or locks
// the machine, so they are refused whatever an alert says. On Windows they
// are only protected where Windows keeps them: malware named svchost.exe in
// a Temp folder is still fair game.
var (
	criticalWindowsPrograms = map[string]bool{
		"system": true, "registry": true, "smss.exe": true, "csrss.exe": true, "wininit.exe": true,
		"winlogon.exe": true, "services.exe": true, "lsass.exe": true, "lsaiso.exe": true,
		"svchost.exe": true, "fontdrvhost.exe": true, "dwm.exe": true, "explorer.exe": true,
		"sihost.exe": true, "taskhostw.exe": true, "spoolsv.exe": true, "memcompression": true,
	}
	// Security software is protected wherever it is installed.
	protectedEverywhere = map[string]bool{
		"msmpeng.exe": true, "nissrv.exe": true, "securityhealthservice.exe": true, "mssense.exe": true,
		"seer-agent.exe": true, "seer-agent": true, "seer-responder": true,
	}
	criticalLinuxPrograms = map[string]bool{
		"systemd": true, "init": true, "sshd": true, "dbus-daemon": true, "systemd-journald": true,
		"systemd-logind": true, "dockerd": true, "containerd": true, "kubelet": true,
	}
)

func (r *Responder) protectedProcess(pid int, program string) string {
	if pid <= 4 || pid == os.Getpid() || pid == os.Getppid() {
		return "it is a core system process or SEER itself"
	}

	name := strings.ToLower(filepath.Base(strings.TrimSuffix(program, " (deleted)")))
	if r.isSelf(program) {
		return "it is part of SEER"
	}
	if protectedEverywhere[name] {
		return name + " is security software"
	}

	if r.Windows {
		if criticalWindowsPrograms[name] && (r.SystemRoot == "" || r.inside(program, r.SystemRoot)) {
			return name + " keeps Windows running"
		}
		return ""
	}

	if criticalLinuxPrograms[name] {
		return name + " keeps the system running"
	}
	return ""
}

// killProcess ends a program. A process ID alone is never enough: IDs are
// reused, so by the time SEER acts the number may belong to something else.
// The alert's fingerprint (or, without one, its path) must still match the
// program running under that ID, checked here, on the machine, right before
// acting. With all_instances, every other copy of the same program (same
// fingerprint, wherever it was copied to) is ended too.
func (r *Responder) killProcess(command commandPayload, pid int, fingerprint, path string, all bool) CommandResult {
	fingerprint = strings.ToLower(strings.TrimSpace(fingerprint))
	if fingerprint != "" && !sha256Hex.MatchString(fingerprint) {
		return refused("the program fingerprint is not a SHA-256 value")
	}
	if fingerprint == "" && path == "" {
		return refused("SEER must name the program as well as the process ID, so a reused ID can never end the wrong program")
	}
	if all && fingerprint == "" {
		all = false // copies can only be recognised by fingerprint
	}

	var targets []int
	program := path

	shown, readable, err := r.ProcessExecutable(pid)
	if err == nil {
		program = shown
		if reason := r.protectedProcess(pid, shown); reason != "" {
			return refused("will not end process %d: %s", pid, reason)
		}
		if fingerprint != "" {
			current, hashErr := hashFileFull(readable)
			if hashErr != nil {
				return refused("cannot fingerprint %s, so SEER cannot prove it is the program from the alert", shown)
			}
			if current != fingerprint {
				return refused("process %d is now running a different program (%s); nothing was ended", pid, shown)
			}
		} else if !r.samePath(strings.TrimSuffix(shown, " (deleted)"), path) {
			return refused("process %d is now running %s, not %s; nothing was ended", pid, shown, path)
		}
		targets = append(targets, pid)
	}

	if all {
		targets = append(targets, r.copiesOf(fingerprint, pid)...)
	}

	if len(targets) == 0 {
		return CommandResult{Outcome: "ok", Message: fmt.Sprintf("%s is no longer running: nothing to end", describeProgram(program, pid)),
			Details: map[string]any{"ended": []int{}}}
	}

	if command.DryRun {
		return okResult("practice mode: would end %d process(es) running %s", len(targets), program)
	}

	var ended []int
	var problems []string
	for _, target := range targets {
		if err := r.ForceKill(target); err != nil {
			problems = append(problems, fmt.Sprintf("%d: %v", target, err))
			continue
		}
		ended = append(ended, target)
	}

	details := map[string]any{"ended": ended, "program": program}
	if fingerprint != "" {
		details["sha256"] = fingerprint
	}

	if len(ended) == 0 {
		return CommandResult{Outcome: "failed", Message: "could not end the program: " + strings.Join(problems, "; "), Details: details}
	}

	message := fmt.Sprintf("ended %d process(es) running %s", len(ended), program)
	if len(problems) > 0 {
		message += fmt.Sprintf(" (%d could not be ended: %s)", len(problems), strings.Join(problems, "; "))
	}
	return CommandResult{Outcome: "ok", Message: message, Details: details}
}

func describeProgram(program string, pid int) string {
	if program == "" {
		return fmt.Sprintf("process %d", pid)
	}
	return fmt.Sprintf("%s (process %d)", program, pid)
}

// copiesOf finds other running processes with the same fingerprint. Files
// of a different size are skipped without hashing, so the scan is cheap.
func (r *Responder) copiesOf(fingerprint string, skip int) []int {
	if r.ProcessList == nil {
		return nil
	}

	hashes := map[string]string{}
	var found []int

	for _, pid := range r.ProcessList() {
		if pid == skip || len(found) >= 50 {
			continue
		}
		shown, readable, err := r.ProcessExecutable(pid)
		if err != nil || r.protectedProcess(pid, shown) != "" {
			continue
		}
		sum, seen := hashes[readable]
		if !seen {
			sum, _ = hashFileFull(readable)
			if !strings.HasPrefix(readable, "/proc/") {
				hashes[readable] = sum
			}
		}
		if sum == fingerprint {
			found = append(found, pid)
		}
	}
	return found
}

// ---- quarantine ------------------------------------------------------------

// protectedFile explains why a file must stay where it is.
func (r *Responder) protectedFile(path string) string {
	if r.isSelf(path) {
		return "it belongs to SEER"
	}
	for _, file := range r.ProtectedFiles {
		if r.samePath(path, file) {
			return "the system needs it to start or to let people sign in"
		}
	}
	for _, allowed := range r.AllowedDirs {
		if r.inside(path, allowed) {
			return ""
		}
	}
	for _, dir := range r.ProtectedDirs {
		if r.inside(path, dir) {
			return "it is in a system folder (" + dir + "); remove it by hand after checking"
		}
	}
	return ""
}

// quarantineFile moves one file into the quarantine folder. The file must
// still be the one the alert was about: its fingerprint is checked here,
// right before moving, so a legitimate file that replaced it is left alone.
func (r *Responder) quarantineFile(command commandPayload, path, fingerprint string, now time.Time) CommandResult {
	result, _ := r.quarantine(command, path, fingerprint, true, now)
	return result
}

func (r *Responder) quarantine(command commandPayload, path, fingerprint string, needFingerprint bool, now time.Time) (CommandResult, bool) {
	fingerprint = strings.ToLower(strings.TrimSpace(fingerprint))

	if path == "" || !filepath.IsAbs(path) || strings.ContainsRune(path, 0) {
		return refused("%q is not a full file path", path), false
	}
	path = filepath.Clean(path)

	if fingerprint == "" && needFingerprint {
		return refused("SEER must send the file's fingerprint, so only the file from the alert is moved"), false
	}
	if fingerprint != "" && !sha256Hex.MatchString(fingerprint) {
		return refused("the file fingerprint is not a SHA-256 value"), false
	}
	if reason := r.protectedFile(path); reason != "" {
		return refused("will not move %s: %s", path, reason), false
	}

	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return okResult("%s is already gone: nothing to quarantine", path), false
	}
	if err != nil {
		return failResult("cannot read %s: %v", path, err), false
	}
	if !info.Mode().IsRegular() {
		return refused("%s is not an ordinary file (a folder, link or device)", path), false
	}

	current, err := hashFileFull(path)
	if err != nil {
		return failResult("cannot fingerprint %s (too large or unreadable): %v", path, err), false
	}
	if fingerprint != "" && current != fingerprint {
		return refused("%s has changed since the alert (different fingerprint); it was left in place", path), false
	}

	if command.DryRun {
		return okResult("practice mode: would move %s into quarantine", path), false
	}

	if err := r.prepareQuarantine(); err != nil {
		return failResult("cannot create the quarantine folder: %v", err), false
	}

	stored := filepath.Join(r.QuarantineDir, command.ID+".quarantine")
	if err := moveFile(path, stored); err != nil {
		if r.Windows {
			return failResult("could not move %s: %v (if the program is running, end it first)", path, err), false
		}
		return failResult("could not move %s: %v", path, err), false
	}
	_ = os.Chmod(stored, 0o400)

	r.journal.Quarantine[command.ID] = quarantineEntry{
		Original: path, Stored: stored, SHA256: current, Size: info.Size(), Mode: info.Mode().Perm(), Time: now.Unix(),
	}

	return CommandResult{
		Outcome: "ok",
		Message: fmt.Sprintf("moved %s into quarantine; it can be restored from SEER", path),
		Details: map[string]any{"path": path, "sha256": current, "quarantine_id": command.ID},
	}, true
}

// prepareQuarantine creates the folder. On Windows only SYSTEM and
// administrators may open it, so a quarantined program cannot be started
// again by a user double-clicking it.
func (r *Responder) prepareQuarantine() error {
	if err := os.MkdirAll(r.QuarantineDir, 0o700); err != nil {
		return err
	}
	if r.Windows && r.Run != nil {
		_, _ = r.Run.Run("icacls", r.QuarantineDir, "/inheritance:r",
			"/grant:r", "*S-1-5-18:(OI)(CI)F", "/grant:r", "*S-1-5-32-544:(OI)(CI)F")
	}
	return nil
}

// moveFile renames, or copies and deletes when the file is on another disk.
// A copy whose original cannot be deleted (a running program on Windows)
// is removed again, so the file is never left in two places.
func moveFile(from, to string) error {
	if err := os.Rename(from, to); err == nil {
		return nil
	}

	source, err := os.Open(from)
	if err != nil {
		return err
	}
	defer source.Close()

	target, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(target, source); err != nil {
		target.Close()
		os.Remove(to)
		return err
	}
	if err := target.Close(); err != nil {
		os.Remove(to)
		return err
	}
	source.Close()

	if err := os.Remove(from); err != nil {
		os.Remove(to)
		return err
	}
	return nil
}

func (r *Responder) restoreFile(command commandPayload, id string) CommandResult {
	entry, found := r.journal.Quarantine[id]
	if !found {
		return refused("there is no quarantined file %q on this machine", id)
	}

	if _, err := os.Lstat(entry.Original); err == nil {
		return refused("another file is now at %s; it was not overwritten", entry.Original)
	}

	if command.DryRun {
		return okResult("practice mode: would restore %s", entry.Original)
	}

	if err := os.MkdirAll(filepath.Dir(entry.Original), 0o755); err != nil {
		return failResult("cannot recreate the folder for %s: %v", entry.Original, err)
	}
	if err := moveFile(entry.Stored, entry.Original); err != nil {
		return failResult("could not restore %s: %v", entry.Original, err)
	}
	if entry.Mode != 0 {
		_ = os.Chmod(entry.Original, entry.Mode)
	}

	delete(r.journal.Quarantine, id)
	return CommandResult{Outcome: "ok", Message: "restored " + entry.Original, Details: map[string]any{"path": entry.Original}}
}

// ---- persistence -----------------------------------------------------------

// Autorun registry locations SEER may change: the ones the persistence
// sensor watches, and nothing else. A value that Windows itself needs is
// put back to its default instead of being deleted.
var (
	machineAutorunKeys = []string{
		`Software\Microsoft\Windows\CurrentVersion\Run`,
		`Software\Microsoft\Windows\CurrentVersion\RunOnce`,
		`Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run`,
		`Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`,
		`Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce`,
	}
	userAutorunKeys = machineAutorunKeys[:3]
	// key -> the only value names allowed there
	machineNamedValues = map[string][]string{
		`software\microsoft\windows nt\currentversion\winlogon`:            {"Shell", "Userinit"},
		`software\microsoft\windows nt\currentversion\windows`:             {"AppInit_DLLs"},
		`software\wow6432node\microsoft\windows nt\currentversion\windows`: {"AppInit_DLLs"},
		`system\currentcontrolset\control\session manager`:                 {"BootExecute"},
	}
	ifeoPrefixes = []string{
		`software\microsoft\windows nt\currentversion\image file execution options\`,
		`software\wow6432node\microsoft\windows nt\currentversion\image file execution options\`,
	}
	userSID = regexp.MustCompile(`^S-1-5-21-[0-9-]+$`)
)

// autorunValue splits a sensor path (HKLM\<key>\<name> or
// HKU\<SID>\<key>\<name>) into its parts, if SEER is allowed to change it.
func autorunValue(path string) (root, key, name string, allowed bool) {
	parts := strings.Split(path, `\`)
	if len(parts) < 3 {
		return "", "", "", false
	}

	root = strings.ToUpper(parts[0])
	name = parts[len(parts)-1]
	key = strings.Join(parts[1:len(parts)-1], `\`)
	lower := strings.ToLower(key)

	switch root {
	case "HKLM":
		for _, known := range machineAutorunKeys {
			if lower == strings.ToLower(known) {
				return root, key, name, true
			}
		}
		for known, names := range machineNamedValues {
			if lower == known {
				for _, allowedName := range names {
					if strings.EqualFold(name, allowedName) {
						return root, key, allowedName, true
					}
				}
			}
		}
		for _, prefix := range ifeoPrefixes {
			rest := strings.TrimPrefix(lower, prefix)
			if rest != lower && rest != "" && !strings.Contains(rest, `\`) && strings.EqualFold(name, "Debugger") {
				return root, key, "Debugger", true
			}
		}
	case "HKU":
		sid, rest, found := strings.Cut(key, `\`)
		if !found || !userSID.MatchString(sid) {
			return "", "", "", false
		}
		restLower := strings.ToLower(rest)
		for _, known := range userAutorunKeys {
			if restLower == strings.ToLower(known) {
				return root, key, name, true
			}
		}
		if restLower == `software\microsoft\windows nt\currentversion\winlogon` && strings.EqualFold(name, "Shell") {
			return root, key, "Shell", true
		}
	}
	return "", "", "", false
}

const (
	regSZValue      = 1
	regMultiSZValue = 7
)

// defaultValue is what Windows needs in a value SEER must not simply
// delete. Deleting Userinit, for example, stops anyone from signing in.
func (r *Responder) defaultValue(root, key, name string) (uint32, []byte, bool) {
	if root != "HKLM" {
		return 0, nil, false
	}
	systemRoot := r.SystemRoot
	if systemRoot == "" {
		systemRoot = `C:\Windows`
	}
	switch strings.ToLower(name) {
	case "shell":
		return regSZValue, utf16Bytes("explorer.exe", false), true
	case "userinit":
		return regSZValue, utf16Bytes(systemRoot+`\system32\userinit.exe,`, false), true
	case "appinit_dlls":
		return regSZValue, utf16Bytes("", false), true
	case "bootexecute":
		return regMultiSZValue, utf16Bytes("autocheck autochk *", true), true
	}
	return 0, nil, false
}

// utf16Bytes encodes text as Windows stores it: UTF-16LE with a final NUL
// (two for a REG_MULTI_SZ list).
func utf16Bytes(text string, multi bool) []byte {
	var out []byte
	for _, unit := range utf16Encode(text) {
		out = append(out, byte(unit), byte(unit>>8))
	}
	out = append(out, 0, 0)
	if multi {
		out = append(out, 0, 0)
	}
	return out
}

func utf16Encode(text string) []uint16 {
	var units []uint16
	for _, char := range text {
		if char >= 0x10000 {
			char -= 0x10000
			units = append(units, uint16(0xD800+(char>>10)), uint16(0xDC00+(char&0x3FF)))
			continue
		}
		units = append(units, uint16(char))
	}
	return units
}

// Services Windows (or SEER) cannot do without.
var protectedServices = map[string]bool{
	"seeragent": true, "windefend": true, "wdnissvc": true, "sense": true, "securityhealthservice": true,
	"eventlog": true, "rpcss": true, "dcomlaunch": true, "lsm": true, "samss": true, "schedule": true,
	"winmgmt": true, "plugplay": true, "power": true, "profsvc": true, "mpssvc": true, "bfe": true,
	"dhcp": true, "dnscache": true, "nsi": true, "lanmanworkstation": true, "cryptsvc": true,
	"gpsvc": true, "termservice": true, "wuauserv": true, "trustedinstaller": true,
}

var (
	serviceNamePattern = regexp.MustCompile(`^[A-Za-z0-9_.\- ]{1,128}$`)
	taskName           = regexp.MustCompile(`^(\\[^\\/:*?"<>|]+)+$`)
	servicesKey        = `HKLM\SYSTEM\CurrentControlSet\Services\`
)

var serviceStartWords = map[int]string{0: "boot", 1: "system", 2: "auto", 3: "demand", 4: "disabled"}

// removePersistence takes one persistence item out, keeping a backup.
// category and path are exactly what the persistence sensor reported.
func (r *Responder) removePersistence(command commandPayload, category, path, fingerprint string, now time.Time) CommandResult {
	switch category {
	case catStartupFolder, catDroppedFile, "file":
		result, moved := r.quarantine(command, path, fingerprint, false, now)
		if moved {
			r.journal.Removed[command.ID] = removalEntry{Kind: "file", Category: category, Path: path, Time: now.Unix()}
			result.Details["backup_id"] = command.ID
		}
		return result

	case catRegistryAutorun:
		return r.removeAutorun(command, path, now)

	case catWindowsService:
		return r.disableService(command, path, now)

	case catScheduledTask:
		return r.deleteTask(command, path, now)

	case catHostsFile:
		return refused("SEER does not rewrite the hosts file; the alert shows the changed lines to remove by hand")
	}

	return refused("%q is not something SEER can remove", category)
}

func (r *Responder) removeAutorun(command commandPayload, path string, now time.Time) CommandResult {
	if r.Registry == nil {
		return refused("registry autoruns exist only on Windows")
	}
	root, key, name, allowed := autorunValue(path)
	if !allowed {
		return refused("%s is not an autorun location SEER may change", path)
	}

	kind, data, err := r.Registry.Read(root, key, name)
	if errors.Is(err, os.ErrNotExist) {
		return okResult("%s is already gone: nothing to remove", path)
	}
	if err != nil {
		return failResult("cannot read %s: %v", path, err)
	}

	defaultKind, defaultData, keep := r.defaultValue(root, key, name)
	if command.DryRun {
		if keep {
			return okResult("practice mode: would reset %s to the Windows default", path)
		}
		return okResult("practice mode: would remove %s", path)
	}

	if keep {
		err = r.Registry.Write(root, key, name, defaultKind, defaultData)
	} else {
		err = r.Registry.Delete(root, key, name)
	}
	if err != nil {
		return failResult("could not change %s: %v", path, err)
	}

	r.journal.Removed[command.ID] = removalEntry{
		Kind: "registry", Category: catRegistryAutorun, Path: path, Time: now.Unix(),
		Root: root, Key: key, Name: name, RegType: kind, RegData: base64.StdEncoding.EncodeToString(data),
	}

	verb := "removed"
	if keep {
		verb = "reset to the Windows default"
	}
	return CommandResult{Outcome: "ok", Message: fmt.Sprintf("%s %s; it can be restored from SEER", verb, path),
		Details: map[string]any{"path": path, "backup_id": command.ID}}
}

// disableService stops a service and stops it starting again. The service
// is not deleted, so restoring it is only a matter of its start setting.
func (r *Responder) disableService(command commandPayload, path string, now time.Time) CommandResult {
	if !r.Windows || r.Registry == nil {
		return refused("services can only be disabled on Windows")
	}
	if !strings.HasPrefix(strings.ToLower(path), strings.ToLower(servicesKey)) {
		return refused("%s is not a service", path)
	}
	name := path[len(servicesKey):]
	if !serviceNamePattern.MatchString(name) {
		return refused("%q is not a valid service name", name)
	}
	if protectedServices[strings.ToLower(name)] {
		return refused("will not disable %s: Windows or SEER needs it", name)
	}

	key := `SYSTEM\CurrentControlSet\Services\` + name
	kind, data, err := r.Registry.Read("HKLM", key, "Start")
	if errors.Is(err, os.ErrNotExist) {
		return okResult("service %s is already gone: nothing to disable", name)
	}
	if err != nil || kind != 4 || len(data) < 4 {
		return failResult("cannot read how service %s starts", name)
	}
	start := int(data[0]) | int(data[1])<<8 | int(data[2])<<16 | int(data[3])<<24

	if command.DryRun {
		return okResult("practice mode: would stop and disable service %s", name)
	}

	_, _ = r.Run.Run("sc.exe", "stop", name) // not running is fine
	if out, err := r.Run.Run("sc.exe", "config", name, "start=", "disabled"); err != nil {
		return failResult("could not disable service %s: %s", name, out)
	}

	r.journal.Removed[command.ID] = removalEntry{Kind: "service", Category: catWindowsService, Path: path, Name: name, Start: start, Time: now.Unix()}
	return CommandResult{Outcome: "ok", Message: fmt.Sprintf("stopped and disabled service %s; it can be restored from SEER", name),
		Details: map[string]any{"service": name, "backup_id": command.ID}}
}

// deleteTask deletes a scheduled task after saving its definition.
// Windows' own tasks (\Microsoft\...) are refused.
func (r *Responder) deleteTask(command commandPayload, name string, now time.Time) CommandResult {
	if !r.Windows || r.TasksDir == "" {
		return refused("scheduled tasks can only be removed on Windows")
	}
	if !taskName.MatchString(name) || strings.Contains(name, "..") || len(name) > 512 || strings.Count(name, `\`) > 8 {
		return refused("%q is not a valid task name", name)
	}
	if strings.HasPrefix(strings.ToLower(name), `\microsoft\`) {
		return refused("will not delete %s: it is one of Windows' own tasks", name)
	}

	file := filepath.Join(r.TasksDir, filepath.FromSlash(strings.ReplaceAll(strings.TrimPrefix(name, `\`), `\`, "/")))
	if !r.inside(file, r.TasksDir) {
		return refused("%q is not a valid task name", name)
	}
	definition, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return okResult("task %s is already gone: nothing to remove", name)
	}
	if err != nil || len(definition) > 1<<20 {
		return failResult("cannot save task %s before removing it", name)
	}

	if command.DryRun {
		return okResult("practice mode: would delete task %s", name)
	}

	if out, err := r.Run.Run("schtasks.exe", "/Delete", "/TN", name, "/F"); err != nil {
		return failResult("could not delete task %s: %s", name, out)
	}

	r.journal.Removed[command.ID] = removalEntry{Kind: "task", Category: catScheduledTask, Path: name, Name: name,
		TaskXML: base64.StdEncoding.EncodeToString(definition), Time: now.Unix()}
	return CommandResult{Outcome: "ok", Message: fmt.Sprintf("deleted scheduled task %s; it can be restored from SEER", name),
		Details: map[string]any{"task": name, "backup_id": command.ID}}
}

func (r *Responder) restorePersistence(command commandPayload, id string) CommandResult {
	entry, found := r.journal.Removed[id]
	if !found {
		return refused("there is no removed item %q on this machine", id)
	}

	if command.DryRun {
		return okResult("practice mode: would restore %s", entry.Path)
	}

	switch entry.Kind {
	case "file":
		result := r.restoreFile(command, id)
		if result.Outcome == "ok" {
			delete(r.journal.Removed, id)
		}
		return result

	case "registry":
		if r.Registry == nil {
			return refused("registry values can only be restored on Windows")
		}
		data, _ := base64.StdEncoding.DecodeString(entry.RegData)
		if err := r.Registry.Write(entry.Root, entry.Key, entry.Name, entry.RegType, data); err != nil {
			return failResult("could not restore %s: %v", entry.Path, err)
		}

	case "service":
		word, known := serviceStartWords[entry.Start]
		if !known {
			word = "demand"
		}
		if out, err := r.Run.Run("sc.exe", "config", entry.Name, "start=", word); err != nil {
			return failResult("could not restore service %s: %s", entry.Name, out)
		}
		if entry.Start == 2 {
			_, _ = r.Run.Run("sc.exe", "start", entry.Name)
		}

	case "task":
		definition, _ := base64.StdEncoding.DecodeString(entry.TaskXML)
		if err := r.prepareQuarantine(); err != nil {
			return failResult("cannot prepare the task definition: %v", err)
		}
		file := filepath.Join(r.QuarantineDir, id+".xml")
		if err := os.WriteFile(file, definition, 0o600); err != nil {
			return failResult("cannot prepare the task definition: %v", err)
		}
		out, err := r.Run.Run("schtasks.exe", "/Create", "/TN", entry.Name, "/XML", file, "/F")
		os.Remove(file)
		if err != nil {
			return failResult("could not restore task %s: %s", entry.Name, out)
		}

	default:
		return refused("unknown backup kind %q", entry.Kind)
	}

	delete(r.journal.Removed, id)
	return CommandResult{Outcome: "ok", Message: "restored " + entry.Path, Details: map[string]any{"path": entry.Path}}
}

// ---- isolation -------------------------------------------------------------

// Isolator is a firewall that can cut a machine off from everything except
// a short list of addresses. state is whatever it needs to undo exactly
// what it changed (for Windows, the firewall profiles it had to switch on).
type Isolator interface {
	Isolate(allow []*net.IPNet) (string, error)
	Release(state string) error
}

func hostNet(ip net.IP) *net.IPNet {
	if v4 := ip.To4(); v4 != nil {
		return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}
	}
	return &net.IPNet{IP: ip.To16(), Mask: net.CIDRMask(128, 128)}
}

func parseNets(entries []string) []*net.IPNet {
	var nets []*net.IPNet
	for _, entry := range entries {
		if _, network, err := net.ParseCIDR(entry); err == nil {
			nets = append(nets, network)
		} else if ip := net.ParseIP(entry); ip != nil {
			nets = append(nets, hostNet(ip))
		}
	}
	return nets
}

// isolationAllowList is what stays reachable: SEER (so the machine can be
// released and keeps reporting), DNS (to find SEER), the gateway (so the
// network address is kept) and the administrator's protected addresses.
func (r *Responder) isolationAllowList() ([]*net.IPNet, string) {
	server := r.ServerIPs()
	if len(server) == 0 {
		return nil, "SEER's address could not be found, and isolating now would cut this machine off from SEER"
	}

	seen := map[string]bool{}
	var allow []*net.IPNet
	add := func(network *net.IPNet) {
		if network != nil && !seen[network.String()] {
			seen[network.String()] = true
			allow = append(allow, network)
		}
	}
	for _, group := range [][]net.IP{server, r.DNSServers(), r.Gateways()} {
		for _, ip := range group {
			if ip != nil {
				add(hostNet(ip))
			}
		}
	}
	for _, network := range parseNets(r.Config.Protected) {
		add(network)
	}
	return allow, ""
}

func (r *Responder) isolateHost(command commandPayload, seconds int64, now time.Time) CommandResult {
	isolator, can := r.Firewall.(Isolator)
	if !can {
		return refused("%s cannot isolate this machine", r.Firewall.Name())
	}

	allow, problem := r.isolationAllowList()
	if problem != "" {
		return refused("%s", problem)
	}

	var shown []string
	for _, network := range allow {
		shown = append(shown, network.String())
	}

	if command.DryRun {
		return okResult("practice mode: would isolate this machine for %s, keeping only %s reachable", humanDuration(seconds), strings.Join(shown, ", "))
	}

	state, err := isolator.Isolate(allow)
	if err != nil {
		return failResult("could not isolate this machine: %v", err)
	}

	verb := "isolated this machine"
	if previous := r.journal.Isolation; previous != nil {
		verb = "isolation extended"
		state = joinState(previous.State, state)
	}

	until := now.Add(time.Duration(seconds) * time.Second)
	r.journal.Isolation = &isolationEntry{Until: until.Unix(), Command: command.ID, State: state, Allowed: shown}

	return CommandResult{
		Outcome: "ok",
		Message: fmt.Sprintf("%s for %s: it can reach only SEER, DNS and its gateway (%s)", verb, humanDuration(seconds), strings.Join(shown, ", ")),
		Details: map[string]any{"until": until.UTC().Format(time.RFC3339), "allowed": shown},
	}
}

func joinState(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + "," + b
}

func (r *Responder) releaseHost(command commandPayload, reason string) CommandResult {
	if r.journal.Isolation == nil {
		return okResult("this machine is not isolated: nothing to release")
	}
	if command.DryRun {
		return okResult("practice mode: would release this machine from isolation")
	}
	if err := r.endIsolation(); err != nil {
		return failResult("could not release this machine: %v", err)
	}
	return okResult("released this machine from isolation (%s)", reason)
}

// endIsolation must be called with r.mu held.
func (r *Responder) endIsolation() error {
	entry := r.journal.Isolation
	if entry == nil {
		return nil
	}
	if isolator, can := r.Firewall.(Isolator); can {
		if err := isolator.Release(entry.State); err != nil {
			return err
		}
	}
	r.journal.Isolation = nil
	return nil
}

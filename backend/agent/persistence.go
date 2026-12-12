package main

// Persistence watching for Windows, the job Sysmon events 11/12/13 and
// Wazuh's file and registry integrity monitoring do: notice every new or
// changed way for a program to start by itself (autorun registry keys,
// services, scheduled tasks, Startup folders), executables appearing in
// folders malware favours, and changes to the hosts file.
//
// Each source is compared with a saved baseline (State.Diff), so the first
// scan learns what is already there without reporting it, and a change made
// while the agent was stopped is still reported when it starts again.
//
// This file is the platform-neutral part and is unit tested anywhere;
// persistence_windows.go reads the registry and the disk.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"
)

// What kind of item a persistence entry is. The server judges each kind.
const (
	catRegistryAutorun = "registry_autorun" // Run keys, Winlogon, AppInit, IFEO, BootExecute
	catWindowsService  = "windows_service"
	catScheduledTask   = "scheduled_task"
	catStartupFolder   = "startup_folder"
	catDroppedFile     = "dropped_executable"
	catHostsFile       = "hosts"
)

type persistenceItem struct {
	Category    string
	Path        string // registry key\value, task name or file path
	Command     string // what it runs, when it runs something
	Fingerprint string // compared between scans
	Target      string // the file to hash, when there is one
	Snippet     string // the new content, for small text files (hosts)
}

type persistenceSource struct {
	Scope string // baseline name, one per hive, folder or list
	Items func() ([]persistenceItem, error)
}

type PersistenceSensor struct {
	Out      chan<- Record
	State    *State
	Status   *Status
	Interval time.Duration

	Sources func() []persistenceSource
	Hash    func(path string) (string, error)
	Now     func() time.Time

	window rateWindow
}

func (p *PersistenceSensor) Run(ctx context.Context) {
	for ctx.Err() == nil {
		p.Scan()
		sleep(ctx, p.Interval)
	}
}

func itemKey(item persistenceItem) string { return item.Category + "|" + item.Path }

// Scan compares every source with its baseline and reports the changes.
func (p *PersistenceSensor) Scan() {
	for _, source := range p.Sources() {
		items, err := source.Items()
		if err != nil {
			continue // a folder or key that is not there is not a change
		}

		current := make(map[string]string, len(items))
		byKey := make(map[string]persistenceItem, len(items))
		for _, item := range items {
			key := itemKey(item)
			current[key] = item.Fingerprint
			byKey[key] = item
		}

		added, changed, removed, first := p.State.Diff(source.Scope, current)
		if first {
			continue // learned as the starting point
		}

		for _, key := range added {
			p.report(byKey[key], "added")
		}
		for _, key := range changed {
			p.report(byKey[key], "modified")
		}
		for _, key := range removed {
			category, path, _ := strings.Cut(key, "|")
			p.report(persistenceItem{Category: category, Path: path}, "removed")
		}
	}
}

func (p *PersistenceSensor) report(item persistenceItem, change string) {
	data := map[string]any{
		"platform": "windows",
		"category": item.Category,
		"change":   change,
		"path":     item.Path,
	}
	if item.Command != "" {
		data["command"] = redactCommandLine(item.Command)
	}
	if item.Snippet != "" && change != "removed" {
		data["snippet"] = item.Snippet
	}
	if item.Target != "" && change != "removed" {
		data["target"] = item.Target
		if p.Hash != nil {
			if digest, err := p.Hash(item.Target); err == nil {
				data["sha256"] = digest
			}
		}
	}

	kind := "persistence_change"
	if item.Category == catDroppedFile || item.Category == catHostsFile {
		kind = "file_integrity_change"
	}

	emitObservation(p.Out, p.Status, &p.window, p.Now(), kind, itemKey(item)+"|"+change, data)
}

// ---- helpers --------------------------------------------------------------

// maxHashFileBytes: larger files are not hashed (installers, not payloads).
const maxHashFileBytes = 100 << 20

// hashFileFull returns the SHA-256 of a whole file, the form malware lists use.
func hashFileFull(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil || info.IsDir() || info.Size() > maxHashFileBytes {
		return "", os.ErrInvalid
	}

	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

var (
	envVariable = regexp.MustCompile(`%([A-Za-z0-9_()]+)%`)
	exeEnding   = regexp.MustCompile(`(?i)^(.*?\.(exe|com|bat|cmd|scr|dll|sys|ps1|vbs|js|hta))(\s|,|$)`)
)

// resolveExecutable finds the file a command line starts, the way Windows
// would: a quoted path, or the text up to the first program extension.
// Environment variables are expanded with lookup, and the forms services
// use (\SystemRoot\..., system32\drivers\..., \??\C:\...) are understood.
func resolveExecutable(command string, lookup func(string) string) string {
	command = strings.TrimSpace(command)
	if command == "" {
		return ""
	}

	var path string
	if strings.HasPrefix(command, `"`) {
		if end := strings.Index(command[1:], `"`); end >= 0 {
			path = command[1 : end+1]
		}
	} else if match := exeEnding.FindStringSubmatch(command); match != nil {
		path = match[1]
	} else {
		path = strings.Fields(command)[0]
	}

	path = envVariable.ReplaceAllStringFunc(path, func(token string) string {
		if value := lookup(strings.Trim(token, "%")); value != "" {
			return value
		}
		return token
	})

	windows := lookup("SystemRoot")
	if windows == "" {
		windows = `C:\Windows`
	}
	lower := strings.ToLower(path)
	switch {
	case strings.HasPrefix(path, `\??\`):
		path = path[4:]
	case strings.HasPrefix(lower, `\systemroot\`):
		path = windows + path[len(`\systemroot`):]
	case strings.HasPrefix(lower, `system32\`):
		path = windows + `\` + path
	}

	return path
}

var (
	taskCommand   = regexp.MustCompile(`(?is)<Command>\s*(.*?)\s*</Command>`)
	taskArguments = regexp.MustCompile(`(?is)<Arguments>\s*(.*?)\s*</Arguments>`)
	taskComClass  = regexp.MustCompile(`(?is)<ComHandler>\s*<ClassId>\s*(.*?)\s*</ClassId>`)
)

// decodeTaskXML reads a Task Scheduler file. Windows writes them as UTF-16
// with a byte-order mark; plain UTF-8 is accepted too.
func decodeTaskXML(raw []byte) string {
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		units := make([]uint16, 0, len(raw)/2)
		for i := 2; i+1 < len(raw); i += 2 {
			units = append(units, uint16(raw[i])|uint16(raw[i+1])<<8)
		}
		return string(utf16.Decode(units))
	}
	return strings.TrimPrefix(string(raw), "\uFEFF")
}

// taskAction is what a scheduled task runs: "program arguments", or the
// COM class it calls (many built-in tasks have no program).
func taskAction(content string) string {
	if command := taskCommand.FindStringSubmatch(content); command != nil {
		action := xmlUnescape(command[1])
		if arguments := taskArguments.FindStringSubmatch(content); arguments != nil {
			action += " " + xmlUnescape(arguments[1])
		}
		return strings.TrimSpace(action)
	}
	if class := taskComClass.FindStringSubmatch(content); class != nil {
		return "ComHandler " + strings.TrimSpace(class[1])
	}
	return ""
}

func xmlUnescape(text string) string {
	return strings.NewReplacer("&quot;", `"`, "&apos;", "'", "&lt;", "<", "&gt;", ">", "&amp;", "&").Replace(text)
}

// Executables and scripts worth noticing in folders malware favours.
var droppedSuffix = regexp.MustCompile(`(?i)\.(exe|dll|scr|com|pif|bat|cmd|ps1|psm1|vbs|vbe|js|jse|hta|wsf|jar|lnk|msi)$`)

func isDroppedExecutable(path string) bool { return droppedSuffix.MatchString(path) }

// isUserSID tells real user profiles (S-1-5-21-...) from service accounts
// and the "_Classes" companion hives in HKEY_USERS.
// hostsSnippet keeps the lines of a hosts file that do something, so a
// change shows which name now points where.
func hostsSnippet(content string) string {
	var lines []string
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	text := strings.Join(lines, "\n")
	if len(text) > maxSnippetBytes {
		text = text[:maxSnippetBytes]
	}
	return text
}

func isUserSID(name string) bool {
	return strings.HasPrefix(name, "S-1-5-21-") && !strings.HasSuffix(name, "_Classes")
}

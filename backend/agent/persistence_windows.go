//go:build windows

package main

// The Windows sources for the persistence sensor: autorun registry keys
// (machine and every signed-in user), services, scheduled tasks, Startup
// folders, executables in folders malware favours, and the hosts file.
// These are the places Microsoft's Autoruns tool and Sysmon's registry
// and file events cover.

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

var (
	procRegOpenKeyExW = advapi32.NewProc("RegOpenKeyExW")
	procRegEnumKeyExW = advapi32.NewProc("RegEnumKeyExW")
	procRegEnumValueW = advapi32.NewProc("RegEnumValueW")
	procRegCloseKey   = advapi32.NewProc("RegCloseKey")
)

const (
	hkeyLocalMachine = 0x80000002
	hkeyUsers        = 0x80000003

	keyRead        = 0x20019
	keyWow64_64Key = 0x0100

	regSZ       = 1
	regExpandSZ = 2
	regDWORD    = 4
	regMultiSZ  = 7

	regMoreData    = 234
	regNoMoreItems = 259
)

type registryRoot struct {
	handle uintptr
	name   string // shown in paths: HKLM or HKU\<SID>
}

func regOpen(root uintptr, path string) (uintptr, bool) {
	text, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, false
	}
	var key uintptr
	result, _, _ := procRegOpenKeyExW.Call(root, uintptr(unsafe.Pointer(text)), 0, keyRead|keyWow64_64Key, uintptr(unsafe.Pointer(&key)))
	return key, result == 0
}

func regSubKeys(root uintptr, path string) []string {
	key, ok := regOpen(root, path)
	if !ok {
		return nil
	}
	defer procRegCloseKey.Call(key)

	var names []string
	name := make([]uint16, 512)
	for index := uint32(0); index < 100000; index++ {
		length := uint32(len(name))
		result, _, _ := procRegEnumKeyExW.Call(key, uintptr(index), uintptr(unsafe.Pointer(&name[0])),
			uintptr(unsafe.Pointer(&length)), 0, 0, 0, 0)
		if result != 0 {
			break
		}
		names = append(names, syscall.UTF16ToString(name[:length]))
	}
	return names
}

func decodeRegistryValue(kind uint32, data []byte) string {
	switch kind {
	case regSZ, regExpandSZ, regMultiSZ:
		units := make([]uint16, len(data)/2)
		for i := range units {
			units[i] = binary.LittleEndian.Uint16(data[i*2:])
		}
		text := string(utf16.Decode(units))
		if kind == regMultiSZ {
			parts := strings.Split(strings.TrimRight(text, "\x00"), "\x00")
			return strings.Join(parts, " | ")
		}
		return strings.TrimRight(text, "\x00")
	case regDWORD:
		if len(data) >= 4 {
			return fmt.Sprint(binary.LittleEndian.Uint32(data))
		}
	}
	return ""
}

// regValues reads every value of a key. Only the names in want are kept
// when want is non-empty.
func regValues(root uintptr, path string, want ...string) map[string]string {
	key, ok := regOpen(root, path)
	if !ok {
		return nil
	}
	defer procRegCloseKey.Call(key)

	keep := map[string]bool{}
	for _, name := range want {
		keep[strings.ToLower(name)] = true
	}

	values := map[string]string{}
	name := make([]uint16, 16384)
	data := make([]byte, 64*1024)

	for index := uint32(0); index < 100000; index++ {
		nameLength := uint32(len(name))
		dataLength := uint32(len(data))
		var kind uint32
		result, _, _ := procRegEnumValueW.Call(key, uintptr(index), uintptr(unsafe.Pointer(&name[0])),
			uintptr(unsafe.Pointer(&nameLength)), 0, uintptr(unsafe.Pointer(&kind)),
			uintptr(unsafe.Pointer(&data[0])), uintptr(unsafe.Pointer(&dataLength)))
		if result == regNoMoreItems {
			break
		}
		if result == regMoreData {
			continue // a value over 64 KiB is not an autorun command
		}
		if result != 0 {
			break
		}
		valueName := syscall.UTF16ToString(name[:nameLength])
		if len(keep) > 0 && !keep[strings.ToLower(valueName)] {
			continue
		}
		values[valueName] = decodeRegistryValue(kind, data[:dataLength])
	}
	return values
}

// ---- sources ------------------------------------------------------------

func registryItems(root registryRoot, path, category string, want ...string) []persistenceItem {
	var items []persistenceItem
	for name, value := range regValues(root.handle, path, want...) {
		if value == "" {
			continue
		}
		items = append(items, persistenceItem{
			Category:    category,
			Path:        root.name + `\` + path + `\` + name,
			Command:     value,
			Fingerprint: value,
			Target:      resolveExecutable(value, os.Getenv),
		})
	}
	return items
}

const (
	runKey       = `Software\Microsoft\Windows\CurrentVersion\Run`
	runOnceKey   = `Software\Microsoft\Windows\CurrentVersion\RunOnce`
	policyRunKey = `Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run`
	winlogonKey  = `Software\Microsoft\Windows NT\CurrentVersion\Winlogon`
	ifeoKey      = `Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`
)

func machineAutoruns() ([]persistenceItem, error) {
	hklm := registryRoot{hkeyLocalMachine, "HKLM"}
	var items []persistenceItem

	for _, path := range []string{
		runKey, runOnceKey, policyRunKey,
		`Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`,
		`Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce`,
	} {
		items = append(items, registryItems(hklm, path, catRegistryAutorun)...)
	}

	items = append(items, registryItems(hklm, winlogonKey, catRegistryAutorun, "Shell", "Userinit")...)
	for _, path := range []string{
		`Software\Microsoft\Windows NT\CurrentVersion\Windows`,
		`Software\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows`,
	} {
		items = append(items, registryItems(hklm, path, catRegistryAutorun, "AppInit_DLLs")...)
	}
	items = append(items, registryItems(hklm, `SYSTEM\CurrentControlSet\Control\Session Manager`, catRegistryAutorun, "BootExecute")...)

	// "Run this debugger instead of the program": the classic way to hijack
	// sethc.exe (sticky keys) or any other program.
	for _, base := range []string{ifeoKey, `Software\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`} {
		for _, program := range regSubKeys(hkeyLocalMachine, base) {
			items = append(items, registryItems(hklm, base+`\`+program, catRegistryAutorun, "Debugger")...)
		}
	}

	return items, nil
}

func userAutoruns(sid string) func() ([]persistenceItem, error) {
	return func() ([]persistenceItem, error) {
		// Paths read as HKU\<SID>\Software\...
		users := registryRoot{hkeyUsers, "HKU"}
		var items []persistenceItem
		for _, path := range []string{runKey, runOnceKey, policyRunKey} {
			items = append(items, registryItems(users, sid+`\`+path, catRegistryAutorun)...)
		}
		items = append(items, registryItems(users, sid+`\`+winlogonKey, catRegistryAutorun, "Shell")...)
		return items, nil
	}
}

func services() ([]persistenceItem, error) {
	base := `SYSTEM\CurrentControlSet\Services`
	names := regSubKeys(hkeyLocalMachine, base)
	if names == nil {
		return nil, fmt.Errorf("cannot read the services key")
	}

	var items []persistenceItem
	for _, name := range names {
		image := regValues(hkeyLocalMachine, base+`\`+name, "ImagePath")["ImagePath"]
		if image == "" {
			continue // drivers and settings-only keys without a program
		}
		dll := regValues(hkeyLocalMachine, base+`\`+name+`\Parameters`, "ServiceDll")["ServiceDll"]

		command := image
		target := resolveExecutable(image, os.Getenv)
		if dll != "" {
			// A service run by svchost is really its DLL.
			command += " ServiceDll=" + dll
			target = resolveExecutable(dll, os.Getenv)
		}

		items = append(items, persistenceItem{
			Category: catWindowsService, Path: `HKLM\` + base + `\` + name,
			Command: command, Fingerprint: command, Target: target,
		})
	}
	return items, nil
}

func scheduledTasks() ([]persistenceItem, error) {
	root := filepath.Join(os.Getenv("SystemRoot"), "System32", "Tasks")
	var items []persistenceItem

	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || len(items) >= 5000 {
			return nil
		}
		info, err := entry.Info()
		if err != nil || info.Size() > 1<<20 {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		action := taskAction(decodeTaskXML(raw))
		name := strings.TrimPrefix(path, root)

		item := persistenceItem{Category: catScheduledTask, Path: name, Command: action, Fingerprint: action}
		if !strings.HasPrefix(action, "ComHandler") {
			item.Target = resolveExecutable(action, os.Getenv)
		}
		items = append(items, item)
		return nil
	})
	return items, err
}

func folderItems(dir, category string, depth int, onlyExecutables bool) func() ([]persistenceItem, error) {
	return func() ([]persistenceItem, error) {
		if _, err := os.Stat(dir); err != nil {
			return nil, err
		}
		base := strings.Count(dir, string(os.PathSeparator))
		var items []persistenceItem

		filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || len(items) >= 5000 {
				return nil
			}
			if entry.IsDir() {
				if strings.Count(path, string(os.PathSeparator))-base >= depth {
					return filepath.SkipDir
				}
				return nil
			}
			if strings.EqualFold(entry.Name(), "desktop.ini") || (onlyExecutables && !isDroppedExecutable(path)) {
				return nil
			}
			info, err := entry.Info()
			if err != nil {
				return nil
			}
			items = append(items, persistenceItem{
				Category: category, Path: path, Command: path, Target: path,
				Fingerprint: fmt.Sprintf("%d|%d", info.Size(), info.ModTime().Unix()),
			})
			return nil
		})
		return items, nil
	}
}

func hostsFile() ([]persistenceItem, error) {
	path := filepath.Join(os.Getenv("SystemRoot"), "System32", "drivers", "etc", "hosts")
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	return []persistenceItem{{
		Category: catHostsFile, Path: path,
		Fingerprint: hex.EncodeToString(sum[:]), Snippet: hostsSnippet(string(raw)),
	}}, nil
}

// userProfiles lists the real profile folders under C:\Users.
func userProfiles() []string {
	root := filepath.Join(os.Getenv("SystemDrive")+`\`, "Users")
	entries, _ := os.ReadDir(root)
	var profiles []string
	for _, entry := range entries {
		switch strings.ToLower(entry.Name()) {
		case "public", "default", "default user", "all users":
			continue
		}
		if entry.IsDir() {
			profiles = append(profiles, filepath.Join(root, entry.Name()))
		}
	}
	return profiles
}

func windowsPersistenceSources() []persistenceSource {
	programData := os.Getenv("ProgramData")
	drive := os.Getenv("SystemDrive") + `\`

	sources := []persistenceSource{
		{Scope: "win_autoruns:HKLM", Items: machineAutoruns},
		{Scope: "win_services", Items: services},
		{Scope: "win_tasks", Items: scheduledTasks},
		{Scope: "win_hosts", Items: hostsFile},
		{Scope: "win_startup:machine", Items: folderItems(
			filepath.Join(programData, `Microsoft\Windows\Start Menu\Programs\StartUp`), catStartupFolder, 1, false)},
		{Scope: "win_dropped:public", Items: folderItems(filepath.Join(drive, "Users", "Public"), catDroppedFile, 4, true)},
		{Scope: "win_dropped:perflogs", Items: folderItems(filepath.Join(drive, "PerfLogs"), catDroppedFile, 4, true)},
	}

	// Each signed-in user's own autoruns and Startup folder. A profile seen
	// for the first time is learned silently, so a new user signing in
	// (with OneDrive's and Teams' usual autoruns) is not an alarm.
	for _, sid := range regSubKeys(hkeyUsers, "") {
		if isUserSID(sid) {
			sources = append(sources, persistenceSource{Scope: "win_autoruns:" + sid, Items: userAutoruns(sid)})
		}
	}
	for _, profile := range userProfiles() {
		sources = append(sources, persistenceSource{
			Scope: "win_startup:" + strings.ToLower(filepath.Base(profile)),
			Items: folderItems(filepath.Join(profile, `AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup`), catStartupFolder, 1, false),
		})
	}

	return sources
}

func newWindowsPersistenceSensor(out chan<- Record, state *State, status *Status) *PersistenceSensor {
	return &PersistenceSensor{
		Out: out, State: state, Status: status, Interval: time.Minute,
		Sources: windowsPersistenceSources,
		Hash:    hashFileFull,
		Now:     time.Now,
	}
}

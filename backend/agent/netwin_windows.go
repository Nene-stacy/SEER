//go:build windows

package main

// The Windows network sensor's sources: IP Helper tables for sockets, ARP
// and routes, and the process behind each socket (path, command line and
// account). The same NetworkSensor logic as Linux decides what to report.

import (
	"errors"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	iphlpapi                = syscall.NewLazyDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = iphlpapi.NewProc("GetExtendedUdpTable")
	procGetIpNetTable       = iphlpapi.NewProc("GetIpNetTable")
	procGetIpForwardTable   = iphlpapi.NewProc("GetIpForwardTable")

	kernel32                       = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess                = kernel32.NewProc("OpenProcess")
	procCloseHandle                = kernel32.NewProc("CloseHandle")
	procQueryFullProcessImageNameW = kernel32.NewProc("QueryFullProcessImageNameW")
	procGetProcessTimes            = kernel32.NewProc("GetProcessTimes")

	procNtQueryInformationProcess = syscall.NewLazyDLL("ntdll.dll").NewProc("NtQueryInformationProcess")

	procOpenProcessToken    = advapi32.NewProc("OpenProcessToken")
	procGetTokenInformation = advapi32.NewProc("GetTokenInformation")
	procLookupAccountSidW   = advapi32.NewProc("LookupAccountSidW")
)

const (
	afInet  = 2
	afInet6 = 23

	tcpTableOwnerPidAll = 5
	udpTableOwnerPid    = 1

	errnoBufferTooSmall = 122 // ERROR_INSUFFICIENT_BUFFER

	processQueryLimitedInformation = 0x1000
	processCommandLineInformation  = 60 // Windows 8.1 and later
	statusInfoLengthMismatch       = 0xC0000004
	tokenQuery                     = 0x0008
	tokenUser                      = 1
)

// ipHelperTable calls one of the IP Helper "give me the table" functions.
// They report the needed size first; the table can grow before the second
// call, so it retries with room to spare.
func ipHelperTable(call func(buffer *byte, size *uint32) uintptr) ([]byte, error) {
	var size uint32
	for attempt := 0; attempt < 4; attempt++ {
		var buffer []byte
		var first *byte
		if size > 0 {
			buffer = make([]byte, size)
			first = &buffer[0]
		}
		switch result := call(first, &size); result {
		case 0:
			return buffer[:size], nil
		case errnoBufferTooSmall:
			size += 4096
		default:
			return nil, syscall.Errno(result)
		}
	}
	return nil, errors.New("the table kept growing")
}

func extendedTable(proc *syscall.LazyProc, family, class uintptr) ([]byte, error) {
	return ipHelperTable(func(buffer *byte, size *uint32) uintptr {
		result, _, _ := proc.Call(uintptr(unsafe.Pointer(buffer)), uintptr(unsafe.Pointer(size)), 0, family, class, 0)
		return result
	})
}

// readWindowsSockets lists TCP and UDP sockets with their owning process,
// for IPv4 and IPv6. A machine with IPv6 switched off still reports IPv4.
func readWindowsSockets() ([]Socket, error) {
	type source struct {
		proc          *syscall.LazyProc
		family, class uintptr
		parse         func([]byte) ([]Socket, error)
	}
	sources := []source{
		{procGetExtendedTcpTable, afInet, tcpTableOwnerPidAll, parseTCP4Table},
		{procGetExtendedTcpTable, afInet6, tcpTableOwnerPidAll, parseTCP6Table},
		{procGetExtendedUdpTable, afInet, udpTableOwnerPid, parseUDP4Table},
		{procGetExtendedUdpTable, afInet6, udpTableOwnerPid, parseUDP6Table},
	}

	var all []Socket
	var lastErr error
	worked := false

	for _, s := range sources {
		buffer, err := extendedTable(s.proc, s.family, s.class)
		if err == nil {
			var sockets []Socket
			if sockets, err = s.parse(buffer); err == nil {
				all = append(all, sockets...)
				worked = true
				continue
			}
		}
		lastErr = err
	}

	if !worked {
		return nil, lastErr
	}
	return all, nil
}

func readWindowsARP() (map[string]ARPEntry, map[string]string) {
	arp := map[string]ARPEntry{}
	gateways := map[string]string{}

	if buffer, err := ipHelperTable(func(buffer *byte, size *uint32) uintptr {
		result, _, _ := procGetIpNetTable.Call(uintptr(unsafe.Pointer(buffer)), uintptr(unsafe.Pointer(size)), 0)
		return result
	}); err == nil {
		if parsed, err := parseIPNetTable(buffer); err == nil {
			arp = parsed
		}
	}

	if buffer, err := ipHelperTable(func(buffer *byte, size *uint32) uintptr {
		result, _, _ := procGetIpForwardTable.Call(uintptr(unsafe.Pointer(buffer)), uintptr(unsafe.Pointer(size)), 0)
		return result
	}); err == nil {
		if parsed, err := parseRouteTable(buffer); err == nil {
			gateways = parsed
		}
	}

	return arp, gateways
}

// ---- the process behind a socket ---------------------------------------

type cachedProcess struct {
	created uint64 // creation time, so a reused process ID is not confused
	info    ProcInfo
}

type windowsOwners struct {
	mu     sync.Mutex
	cache  map[uint64]cachedProcess
	hashes map[string]fileHash // program path -> fingerprint
}

type fileHash struct {
	size, modified int64
	sha256         string
}

func newWindowsOwners() *windowsOwners {
	return &windowsOwners{cache: map[uint64]cachedProcess{}, hashes: map[string]fileHash{}}
}

// programHash fingerprints a program file once per version of it, however
// many processes run it.
func (w *windowsOwners) programHash(path string) string {
	if path == "" {
		return ""
	}
	info, err := os.Stat(path)
	if err != nil {
		return ""
	}
	if known, ok := w.hashes[path]; ok && known.size == info.Size() && known.modified == info.ModTime().UnixNano() {
		return known.sha256
	}
	digest, err := hashFileFull(path)
	if err != nil {
		return ""
	}
	if len(w.hashes) >= 5000 {
		w.hashes = map[string]fileHash{}
	}
	w.hashes[path] = fileHash{size: info.Size(), modified: info.ModTime().UnixNano(), sha256: digest}
	return digest
}

func closeKernelHandle(handle uintptr) { procCloseHandle.Call(handle) }

func processCreated(handle uintptr) uint64 {
	var creation, exit, kernel, user [2]uint32
	ok, _, _ := procGetProcessTimes.Call(handle, uintptr(unsafe.Pointer(&creation)),
		uintptr(unsafe.Pointer(&exit)), uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user)))
	if ok == 0 {
		return 0
	}
	return uint64(creation[1])<<32 | uint64(creation[0])
}

func processImage(handle uintptr) string {
	buffer := make([]uint16, 1024)
	size := uint32(len(buffer))
	ok, _, _ := procQueryFullProcessImageNameW.Call(handle, 0, uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&size)))
	if ok == 0 {
		return ""
	}
	return syscall.UTF16ToString(buffer[:size])
}

// processCommandLine asks Windows for another process's command line
// (ProcessCommandLineInformation). The answer is a UNICODE_STRING whose
// text lives in the same buffer.
func processCommandLine(handle uintptr) string {
	var needed uint32
	status, _, _ := procNtQueryInformationProcess.Call(handle, processCommandLineInformation, 0, 0, uintptr(unsafe.Pointer(&needed)))
	if uint32(status) != statusInfoLengthMismatch || needed == 0 || needed > 1<<20 {
		return ""
	}

	buffer := make([]byte, needed)
	status, _, _ = procNtQueryInformationProcess.Call(handle, processCommandLineInformation,
		uintptr(unsafe.Pointer(&buffer[0])), uintptr(needed), uintptr(unsafe.Pointer(&needed)))
	if status != 0 {
		return ""
	}

	type unicodeString struct {
		Length, MaximumLength uint16
		Buffer                *uint16
	}
	text := (*unicodeString)(unsafe.Pointer(&buffer[0]))
	if text.Buffer == nil || text.Length == 0 {
		return ""
	}
	chars := unsafe.Slice(text.Buffer, int(text.Length)/2)
	return syscall.UTF16ToString(chars)
}

// processUser names the account a process runs as, e.g. CORP\bob.
func processUser(handle uintptr) string {
	var token uintptr
	if ok, _, _ := procOpenProcessToken.Call(handle, tokenQuery, uintptr(unsafe.Pointer(&token))); ok == 0 {
		return ""
	}
	defer closeKernelHandle(token)

	var needed uint32
	procGetTokenInformation.Call(token, tokenUser, 0, 0, uintptr(unsafe.Pointer(&needed)))
	if needed == 0 || needed > 4096 {
		return ""
	}
	buffer := make([]byte, needed)
	if ok, _, _ := procGetTokenInformation.Call(token, tokenUser, uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(needed), uintptr(unsafe.Pointer(&needed))); ok == 0 {
		return ""
	}
	sid := *(*uintptr)(unsafe.Pointer(&buffer[0])) // TOKEN_USER.User.Sid

	name := make([]uint16, 256)
	domain := make([]uint16, 256)
	nameLen, domainLen := uint32(len(name)), uint32(len(domain))
	var use uint32
	if ok, _, _ := procLookupAccountSidW.Call(0, sid, uintptr(unsafe.Pointer(&name[0])), uintptr(unsafe.Pointer(&nameLen)),
		uintptr(unsafe.Pointer(&domain[0])), uintptr(unsafe.Pointer(&domainLen)), uintptr(unsafe.Pointer(&use))); ok == 0 {
		return ""
	}
	runtime.KeepAlive(buffer) // the SID lives inside it

	account := syscall.UTF16ToString(name[:nameLen])
	if domainName := syscall.UTF16ToString(domain[:domainLen]); domainName != "" {
		return domainName + `\` + account
	}
	return account
}

func (w *windowsOwners) describe(pid uint64) (ProcInfo, bool) {
	switch pid {
	case 0:
		return ProcInfo{PID: 0, Name: "System Idle Process"}, true
	case 4:
		return ProcInfo{PID: 4, Name: "System", User: `NT AUTHORITY\SYSTEM`}, true
	}

	handle, _, _ := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(pid))
	if handle == 0 {
		return ProcInfo{}, false
	}
	defer closeKernelHandle(handle)

	created := processCreated(handle)
	if cached, ok := w.cache[pid]; ok && cached.created == created && created != 0 {
		return cached.info, true
	}

	exe := processImage(handle)
	info := ProcInfo{
		PID: int(pid), Name: baseName(exe), Exe: exe,
		Cmdline: redactCommandLine(processCommandLine(handle)),
		User:    processUser(handle),
		UID:     -1,
		SHA256:  w.programHash(exe),
	}
	w.cache[pid] = cachedProcess{created: created, info: info}
	return info, exe != ""
}

// Lookup describes the processes behind the wanted sockets. It reports
// whether every one could be read (protected processes sometimes cannot).
func (w *windowsOwners) Lookup(wanted map[uint64]bool) (map[uint64]ProcInfo, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()

	owners := map[uint64]ProcInfo{}
	complete := true
	for pid := range wanted {
		if info, ok := w.describe(pid); ok {
			owners[pid] = info
		} else {
			complete = false
		}
	}
	return owners, complete
}

// Forget drops processes that no longer own any socket.
func (w *windowsOwners) Forget(alive map[uint64]bool) {
	w.mu.Lock()
	defer w.mu.Unlock()

	for pid := range w.cache {
		if !alive[pid] {
			delete(w.cache, pid)
		}
	}
}

func newWindowsNetworkSensor(out chan<- Record, state *State, status *Status, interval time.Duration) *NetworkSensor {
	owners := newWindowsOwners()
	return &NetworkSensor{
		Out: out, State: state, Status: status, Interval: interval,
		Sockets: readWindowsSockets,
		Owners:  owners.Lookup,
		Forget:  owners.Forget,
		ARP:     readWindowsARP,
		Now:     time.Now,
		seen:    map[string]time.Time{},
	}
}

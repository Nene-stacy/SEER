//go:build windows

package main

// Running as a real Windows service, using advapi32.dll directly so the
// agent keeps to the standard library. Windows starts the program with the
// "service" command; it hands control to the Service Control Manager,
// which calls serviceMain on its own thread. A Stop (or system shutdown)
// cancels the agent's context, and the agent's usual clean shutdown runs:
// unsent events are given one last try and positions are saved.

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

const serviceName = "SeerAgent"

var (
	advapi32                          = syscall.NewLazyDLL("advapi32.dll")
	procStartServiceCtrlDispatcherW   = advapi32.NewProc("StartServiceCtrlDispatcherW")
	procRegisterServiceCtrlHandlerExW = advapi32.NewProc("RegisterServiceCtrlHandlerExW")
	procSetServiceStatus              = advapi32.NewProc("SetServiceStatus")
)

const (
	serviceWin32OwnProcess = 0x10

	serviceStopped      = 1
	serviceStartPending = 2
	serviceStopPending  = 3
	serviceRunning      = 4

	serviceAcceptStop     = 0x1
	serviceAcceptShutdown = 0x4

	serviceControlStop        = 1
	serviceControlInterrogate = 4
	serviceControlShutdown    = 5

	errorServiceSpecific                              = 1066
	errorFailedServiceControllerConnect syscall.Errno = 1063
)

type serviceStatus struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
}

type serviceTableEntry struct {
	ServiceName *uint16
	ServiceProc uintptr
}

var service struct {
	handle uintptr
	status serviceStatus
	cancel context.CancelFunc
	config string
	exit   int
}

// Callbacks are made once: Windows calls back into Go through them.
var (
	serviceMainCallback    = syscall.NewCallback(serviceMain)
	serviceHandlerCallback = syscall.NewCallback(serviceHandler)
)

func setServiceState(state uint32) {
	service.status.CurrentState = state
	if state == serviceStartPending || state == serviceStopPending {
		service.status.CheckPoint++
		service.status.WaitHint = 30000
	} else {
		service.status.CheckPoint, service.status.WaitHint = 0, 0
	}
	procSetServiceStatus.Call(service.handle, uintptr(unsafe.Pointer(&service.status)))
}

func serviceHandler(control, eventType, eventData, context uintptr) uintptr {
	switch uint32(control) {
	case serviceControlStop, serviceControlShutdown:
		setServiceState(serviceStopPending)
		if service.cancel != nil {
			service.cancel()
		}
	case serviceControlInterrogate:
		setServiceState(service.status.CurrentState)
	}
	return 0
}

func serviceMain(argc, argv uintptr) uintptr {
	name, _ := syscall.UTF16PtrFromString(serviceName)

	handle, _, err := procRegisterServiceCtrlHandlerExW.Call(uintptr(unsafe.Pointer(name)), serviceHandlerCallback, 0)
	if handle == 0 {
		log.Printf("cannot register the service handler: %v", err)
		service.exit = 1
		return 0
	}

	service.handle = handle
	service.status.ServiceType = serviceWin32OwnProcess
	setServiceState(serviceStartPending)

	ctx, cancel := context.WithCancel(context.Background())
	service.cancel = cancel

	service.status.ControlsAccepted = serviceAcceptStop | serviceAcceptShutdown
	setServiceState(serviceRunning)

	code := runAgentWith(ctx, service.config)
	cancel()

	service.exit = code
	service.status.ControlsAccepted = 0
	if code != 0 {
		// Windows then applies the service's recovery actions (restart).
		service.status.Win32ExitCode = errorServiceSpecific
		service.status.ServiceSpecificExitCode = uint32(code)
	}
	setServiceState(serviceStopped)
	return 0
}

// openServiceLog sends the log to a file, because a service has no window.
// A log over 10 MB is set aside as agent.log.old when the service starts.
func openServiceLog() {
	dir := filepath.Join(programDataDir(), "logs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}

	path := filepath.Join(dir, "agent.log")
	if info, err := os.Stat(path); err == nil && info.Size() > 10<<20 {
		_ = os.Rename(path, path+".old")
	}

	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	log.SetOutput(io.MultiWriter(file))
}

func runService(configPath string) int {
	service.config = configPath
	openServiceLog()

	name, _ := syscall.UTF16PtrFromString(serviceName)
	table := []serviceTableEntry{{ServiceName: name, ServiceProc: serviceMainCallback}, {}}

	ok, _, err := procStartServiceCtrlDispatcherW.Call(uintptr(unsafe.Pointer(&table[0])))
	if ok == 0 {
		if errno, isErrno := err.(syscall.Errno); isErrno && errno == errorFailedServiceControllerConnect {
			fmt.Println("The service command is used by Windows to start the SEER Agent service.")
			fmt.Println("To run the agent in this window instead: seer-agent run")
			return 2
		}
		log.Printf("cannot start as a service: %v", err)
		return 1
	}

	return service.exit
}

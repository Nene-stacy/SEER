//go:build windows

package main

// The Windows calls behind the endpoint actions: which program a process
// runs, the list of processes, ending one, and reading or changing one
// autorun registry value. Everything else lives in responder_endpoint.go.

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

var (
	procK32EnumProcesses = kernel32.NewProc("K32EnumProcesses")
	procTerminateProcess = kernel32.NewProc("TerminateProcess")
	procRegQueryValueExW = advapi32.NewProc("RegQueryValueExW")
	procRegSetValueExW   = advapi32.NewProc("RegSetValueExW")
	procRegDeleteValueW  = advapi32.NewProc("RegDeleteValueW")
	errRegistryNotFound  = syscall.Errno(2)
	processTerminate     = uintptr(0x0001)
	processQueryLimited  = uintptr(0x1000)
	registryQueryAndSet  = uintptr(0x0001 | 0x0002 | keyWow64_64Key)
)

func winProcessExecutable(pid int) (string, string, error) {
	handle, _, err := procOpenProcess.Call(processQueryLimited, 0, uintptr(pid))
	if handle == 0 {
		return "", "", fmt.Errorf("process %d: %v", pid, err)
	}
	defer closeKernelHandle(handle)

	image := processImage(handle)
	if image == "" {
		return "", "", fmt.Errorf("process %d has no program path", pid)
	}
	return image, image, nil
}

func winProcessList() []int {
	size := 4096
	for range 4 {
		pids := make([]uint32, size)
		var needed uint32
		result, _, _ := procK32EnumProcesses.Call(uintptr(unsafe.Pointer(&pids[0])), uintptr(len(pids)*4), uintptr(unsafe.Pointer(&needed)))
		if result == 0 {
			return nil
		}
		count := int(needed / 4)
		if count < size {
			out := make([]int, 0, count)
			for _, pid := range pids[:count] {
				out = append(out, int(pid))
			}
			return out
		}
		size *= 2
	}
	return nil
}

func winTerminate(pid int) error {
	handle, _, err := procOpenProcess.Call(processTerminate, 0, uintptr(pid))
	if handle == 0 {
		return fmt.Errorf("cannot open process %d: %v", pid, err)
	}
	defer closeKernelHandle(handle)

	if result, _, err := procTerminateProcess.Call(handle, 1); result == 0 {
		return fmt.Errorf("cannot end process %d: %v", pid, err)
	}
	return nil
}

// ---- registry --------------------------------------------------------------

type winRegistry struct{}

func registryRootHandle(root string) (uintptr, error) {
	switch root {
	case "HKLM":
		return hkeyLocalMachine, nil
	case "HKU":
		return hkeyUsers, nil
	}
	return 0, fmt.Errorf("unknown registry root %q", root)
}

func openForChange(root, key string) (uintptr, error) {
	base, err := registryRootHandle(root)
	if err != nil {
		return 0, err
	}
	text, err := syscall.UTF16PtrFromString(key)
	if err != nil {
		return 0, err
	}
	var handle uintptr
	result, _, _ := procRegOpenKeyExW.Call(base, uintptr(unsafe.Pointer(text)), 0, registryQueryAndSet, uintptr(unsafe.Pointer(&handle)))
	if result != 0 {
		if syscall.Errno(result) == errRegistryNotFound {
			return 0, os.ErrNotExist
		}
		return 0, syscall.Errno(result)
	}
	return handle, nil
}

func (winRegistry) Read(root, key, name string) (uint32, []byte, error) {
	handle, err := openForChange(root, key)
	if err != nil {
		return 0, nil, err
	}
	defer procRegCloseKey.Call(handle)

	valueName, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, nil, err
	}

	var kind, size uint32
	result, _, _ := procRegQueryValueExW.Call(handle, uintptr(unsafe.Pointer(valueName)), 0, uintptr(unsafe.Pointer(&kind)), 0, uintptr(unsafe.Pointer(&size)))
	if result != 0 {
		if syscall.Errno(result) == errRegistryNotFound {
			return 0, nil, os.ErrNotExist
		}
		return 0, nil, syscall.Errno(result)
	}
	if size == 0 {
		return kind, nil, nil
	}
	if size > 1<<20 {
		return 0, nil, errors.New("value is too large to back up")
	}

	data := make([]byte, size)
	result, _, _ = procRegQueryValueExW.Call(handle, uintptr(unsafe.Pointer(valueName)), 0, uintptr(unsafe.Pointer(&kind)), uintptr(unsafe.Pointer(&data[0])), uintptr(unsafe.Pointer(&size)))
	if result != 0 {
		return 0, nil, syscall.Errno(result)
	}
	return kind, data[:size], nil
}

func (winRegistry) Write(root, key, name string, kind uint32, data []byte) error {
	handle, err := openForChange(root, key)
	if err != nil {
		return err
	}
	defer procRegCloseKey.Call(handle)

	valueName, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var pointer uintptr
	if len(data) > 0 {
		pointer = uintptr(unsafe.Pointer(&data[0]))
	}
	if result, _, _ := procRegSetValueExW.Call(handle, uintptr(unsafe.Pointer(valueName)), 0, uintptr(kind), pointer, uintptr(len(data))); result != 0 {
		return syscall.Errno(result)
	}
	return nil
}

func (winRegistry) Delete(root, key, name string) error {
	handle, err := openForChange(root, key)
	if err != nil {
		return err
	}
	defer procRegCloseKey.Call(handle)

	valueName, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	if result, _, _ := procRegDeleteValueW.Call(handle, uintptr(unsafe.Pointer(valueName))); result != 0 {
		if syscall.Errno(result) == errRegistryNotFound {
			return nil
		}
		return syscall.Errno(result)
	}
	return nil
}

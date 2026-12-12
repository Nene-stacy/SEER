//go:build windows

package main

// The Windows half of the Event Log collector: calls into wevtapi.dll
// through the standard library, so the agent needs no outside packages.

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

var (
	wevtapi                      = syscall.NewLazyDLL("wevtapi.dll")
	procEvtQuery                 = wevtapi.NewProc("EvtQuery")
	procEvtNext                  = wevtapi.NewProc("EvtNext")
	procEvtRender                = wevtapi.NewProc("EvtRender")
	procEvtClose                 = wevtapi.NewProc("EvtClose")
	procEvtOpenPublisherMetadata = wevtapi.NewProc("EvtOpenPublisherMetadata")
	procEvtFormatMessage         = wevtapi.NewProc("EvtFormatMessage")
)

const (
	evtQueryChannelPath         = 0x1
	evtQueryForwardDirection    = 0x100
	evtQueryReverseDirection    = 0x200
	evtQueryTolerateQueryErrors = 0x1000
	evtRenderEventXML           = 1
	evtFormatMessageEvent       = 1
	evtNextTimeoutMs            = 1000
	evtNextChunk                = 50

	errnoAccessDenied       syscall.Errno = 5
	errnoInsufficientBuffer syscall.Errno = 122
	errnoNoMoreItems        syscall.Errno = 259
	errnoChannelNotFound    syscall.Errno = 15007
	errnoUnresolvedInsert   syscall.Errno = 15029
	errnoUnresolvedParam    syscall.Errno = 15030
)

type wevtSource struct {
	mu         sync.Mutex
	publishers map[string]uintptr // provider name -> metadata handle (0 = none)
}

func newWevtSource() *wevtSource {
	return &wevtSource{publishers: map[string]uintptr{}}
}

func closeHandle(handle uintptr) {
	if handle != 0 {
		procEvtClose.Call(handle)
	}
}

func mapQueryError(err error) error {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case errnoChannelNotFound:
			return errChannelMissing
		case errnoAccessDenied:
			return fmt.Errorf("%w (the agent must run as SYSTEM or in Event Log Readers)", errAccessDenied)
		}
	}
	return err
}

func (s *wevtSource) query(channel, query string, flags uintptr) (uintptr, error) {
	path, err := syscall.UTF16PtrFromString(channel)
	if err != nil {
		return 0, err
	}
	text, err := syscall.UTF16PtrFromString(query)
	if err != nil {
		return 0, err
	}

	handle, _, callErr := procEvtQuery.Call(0, uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(text)), flags)
	if handle == 0 {
		return 0, mapQueryError(callErr)
	}
	return handle, nil
}

// next returns up to want event handles from a result set.
func next(results uintptr, want int) ([]uintptr, error) {
	handles := make([]uintptr, want)
	var returned uint32

	ok, _, err := procEvtNext.Call(results, uintptr(want), uintptr(unsafe.Pointer(&handles[0])),
		evtNextTimeoutMs, 0, uintptr(unsafe.Pointer(&returned)))
	if ok == 0 {
		if errno, isErrno := err.(syscall.Errno); isErrno && errno == errnoNoMoreItems {
			return nil, nil
		}
		return nil, err
	}
	return handles[:returned], nil
}

// renderXML returns an event's XML. Windows says how big the buffer must be
// on the first call, and the second call fills it.
func renderXML(event uintptr) (string, error) {
	var used, properties uint32

	ok, _, err := procEvtRender.Call(0, event, evtRenderEventXML, 0, 0,
		uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&properties)))
	if ok == 0 {
		if errno, isErrno := err.(syscall.Errno); !isErrno || errno != errnoInsufficientBuffer {
			return "", err
		}
	}

	buffer := make([]uint16, used/2+1)
	ok, _, err = procEvtRender.Call(0, event, evtRenderEventXML, uintptr(len(buffer)*2),
		uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&properties)))
	if ok == 0 {
		return "", err
	}
	return syscall.UTF16ToString(buffer), nil
}

// providerName pulls <Provider Name='...'> out of rendered XML without a
// full parse; the full parse happens later in eventFields.
func providerName(eventXML string) string {
	for _, quote := range []string{"'", `"`} {
		marker := "<Provider Name=" + quote
		if start := strings.Index(eventXML, marker); start >= 0 {
			rest := eventXML[start+len(marker):]
			if end := strings.Index(rest, quote); end >= 0 {
				return rest[:end]
			}
		}
	}
	return ""
}

func (s *wevtSource) publisher(name string) uintptr {
	s.mu.Lock()
	defer s.mu.Unlock()

	if handle, known := s.publishers[name]; known {
		return handle
	}

	var handle uintptr
	if pointer, err := syscall.UTF16PtrFromString(name); err == nil && name != "" {
		handle, _, _ = procEvtOpenPublisherMetadata.Call(0, uintptr(unsafe.Pointer(pointer)), 0, 0, 0)
	}
	// Remembered even when 0, so a provider with no message file is not
	// looked up again for every event.
	s.publishers[name] = handle
	return handle
}

// formatMessage renders the event's readable text. It is a convenience
// for analysts; an event is still sent when it has no message.
func (s *wevtSource) formatMessage(event uintptr, provider string) string {
	metadata := s.publisher(provider)
	if metadata == 0 {
		return ""
	}

	var used uint32
	ok, _, err := procEvtFormatMessage.Call(metadata, event, 0, 0, 0, evtFormatMessageEvent, 0, 0,
		uintptr(unsafe.Pointer(&used)))
	if ok == 0 {
		if errno, isErrno := err.(syscall.Errno); !isErrno || errno != errnoInsufficientBuffer || used == 0 {
			return ""
		}
	}

	buffer := make([]uint16, used+1)
	ok, _, err = procEvtFormatMessage.Call(metadata, event, 0, 0, 0, evtFormatMessageEvent,
		uintptr(len(buffer)), uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&used)))
	if ok == 0 {
		// Missing insertion values still leave a usable message.
		if errno, isErrno := err.(syscall.Errno); !isErrno || (errno != errnoUnresolvedInsert && errno != errnoUnresolvedParam) {
			return ""
		}
	}
	return syscall.UTF16ToString(buffer)
}

// recordNumber reads EventRecordID out of rendered XML.
func recordNumber(eventXML string) uint64 {
	start := strings.Index(eventXML, "<EventRecordID>")
	if start < 0 {
		return 0
	}
	rest := eventXML[start+len("<EventRecordID>"):]
	end := strings.Index(rest, "<")
	if end < 0 {
		return 0
	}
	value, _ := strconv.ParseUint(strings.TrimSpace(rest[:end]), 10, 64)
	return value
}

func (s *wevtSource) Newest(channel string) (uint64, error) {
	results, err := s.query(channel, "*", evtQueryChannelPath|evtQueryReverseDirection)
	if err != nil {
		return 0, err
	}
	defer closeHandle(results)

	handles, err := next(results, 1)
	if err != nil || len(handles) == 0 {
		return 0, err
	}
	defer closeHandle(handles[0])

	eventXML, err := renderXML(handles[0])
	if err != nil {
		return 0, err
	}
	return recordNumber(eventXML), nil
}

func (s *wevtSource) Read(channel, query string, max int) ([]rawEvent, error) {
	results, err := s.query(channel, query, evtQueryChannelPath|evtQueryForwardDirection|evtQueryTolerateQueryErrors)
	if err != nil {
		return nil, err
	}
	defer closeHandle(results)

	var events []rawEvent

	for len(events) < max {
		want := evtNextChunk
		if remaining := max - len(events); remaining < want {
			want = remaining
		}

		handles, err := next(results, want)
		if err != nil {
			return events, err
		}
		if len(handles) == 0 {
			break
		}

		for _, handle := range handles {
			if eventXML, err := renderXML(handle); err == nil {
				events = append(events, rawEvent{XML: eventXML, Message: s.formatMessage(handle, providerName(eventXML))})
			}
			closeHandle(handle)
		}
	}

	return events, nil
}

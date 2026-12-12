//go:build windows

package main

import (
	"errors"
	"sync"
)

// On Windows the agent service already runs as LocalSystem (it has to, to
// read the Security log), so a separate privileged process would add a
// moving part without adding a boundary. This is the same model the Wazuh
// agent uses. What keeps response safe is unchanged: every command must
// carry a valid SEER signature for this device and tenant, must not have
// expired or run before, and must pass the protected-target checks.

var (
	inProcessMu        sync.Mutex
	inProcessResponder *Responder
)

func setInProcessResponder(r *Responder) {
	inProcessMu.Lock()
	defer inProcessMu.Unlock()
	inProcessResponder = r
}

// askResponder hands one request to the in-process helper. When response
// was not enabled at install time there is no helper, and the courier
// reports "not ready" exactly as it does on Linux without the socket.
func askResponder(_ string, request responderRequest) (responderReply, error) {
	inProcessMu.Lock()
	responder := inProcessResponder
	inProcessMu.Unlock()

	if responder == nil {
		return responderReply{}, errors.New("response is not enabled on this machine")
	}

	reply := responder.handle(request)
	if reply.Error != "" {
		return reply, errors.New(reply.Error)
	}
	return reply, nil
}

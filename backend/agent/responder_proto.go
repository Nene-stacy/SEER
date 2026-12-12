package main

import "fmt"

// Requests the agent may send to the response helper. On Linux they travel
// over a local socket to a separate root process; on Windows the helper runs
// inside the agent service and the same requests are handled in-process.
type responderRequest struct {
	Op       string    `json:"op"` // execute, status, notes, ack
	Envelope *Envelope `json:"envelope,omitempty"`
	IDs      []string  `json:"ids,omitempty"`
}

type responderReply struct {
	Result *CommandResult   `json:"result,omitempty"`
	Status *ResponderStatus `json:"status,omitempty"`
	Notes  []Note           `json:"notes,omitempty"`
	Error  string           `json:"error,omitempty"`
}

// handle answers one request. It is the only way into the helper on either
// platform, and every command it runs still has to pass Execute's signature,
// device, tenant, expiry and replay checks.
func (r *Responder) handle(request responderRequest) responderReply {
	switch request.Op {
	case "execute":
		if request.Envelope == nil {
			return responderReply{Error: "missing command"}
		}
		result := r.Execute(*request.Envelope)
		return responderReply{Result: &result}
	case "status":
		status := r.Status()
		return responderReply{Status: &status}
	case "notes":
		return responderReply{Notes: r.Notes()}
	case "ack":
		r.Ack(request.IDs)
		return responderReply{}
	default:
		return responderReply{Error: "unknown request"}
	}
}

// runResponderReset removes everything SEER added to this machine: the
// operator's own kill switch, usable even when SEER is unreachable.
func runResponderReset(configPath string) int {
	cfg, err := LoadResponderConfig(configPath)
	if err != nil {
		fmt.Println("FAILED:", err)
		return 1
	}

	run := execRunner{}
	firewall, err := detectFirewall(run)
	if err != nil {
		fmt.Println("FAILED:", err)
		return 1
	}

	responder, err := NewResponder(cfg, firewall, run)
	if err != nil {
		fmt.Println("FAILED:", err)
		return 1
	}

	fmt.Println("OK:", responder.Reset())
	return 0
}

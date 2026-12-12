package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"time"
)

// The courier carries signed commands from SEER to the response helper
// and the answers back. It cannot do anything itself: it does not hold
// SEER's signing key and the helper checks every signature again.

func (c *Config) responderSocket() string {
	if c.ResponderSocket != "" {
		return c.ResponderSocket
	}
	return defaultResponderSocket
}

// askResponder (one request to the helper, answered by the helper) lives in
// courier_unix.go and courier_windows.go: a local socket to a separate root
// process on Linux, an in-process call on Windows.

type waitingCommand struct {
	ID        string `json:"id"`
	Signed    string `json:"signed"`
	Signature string `json:"signature"`
}

// courier is the unprivileged half of automated response. It talks to SEER
// over the network and hands commands to the root helper over a local socket,
// but it cannot change the firewall or accounts itself. If this process were
// ever taken over, the attacker would still only be able to ask the helper for
// the few actions it allows, and every one needs a valid SEER signature.
type courier struct {
	Client *Client
	Status *Status
	Socket string

	// Answers SEER has not confirmed yet, kept to retry.
	unreported map[string]CommandResult
}

// report tells SEER how a command went. It returns true when SEER has the
// answer (or will never accept one), false when we should try again later.
func (c *courier) report(ctx context.Context, id string, outcome, message string, details map[string]any) bool {
	body := map[string]any{"outcome": outcome, "message": message}
	if details != nil {
		body["details"] = details
	}

	response, err := c.Client.PostJSON(ctx, "/api/v1/agent/commands/"+id+"/result", body)
	if err != nil {
		return false
	}

	// 404 (SEER does not know the command) and 409 can never succeed.
	return response.Status == http.StatusOK || response.Status == http.StatusNotFound || response.Status == http.StatusConflict
}

// Tick does one round: report health, retry unreported answers, fetch
// and run waiting commands, pass on what expired on its own.
func (c *courier) Tick(ctx context.Context) {
	reply, err := askResponder(c.Socket, responderRequest{Op: "status"})
	if err != nil || reply.Status == nil {
		c.Status.SetResponse(ResponseStatus{Ready: false, Message: "response helper not running"})
		return
	}

	c.Status.SetResponse(ResponseStatus{
		Ready: reply.Status.Ready, ActiveBlocks: reply.Status.ActiveBlocks,
		LockedAccounts: reply.Status.LockedAccounts, Message: reply.Status.Message,
	})

	for id, result := range c.unreported {
		if c.report(ctx, id, result.Outcome, result.Message, result.Details) {
			delete(c.unreported, id)
		}
	}

	response, err := c.Client.PostJSON(ctx, "/api/v1/agent/commands/poll", map[string]any{})
	if err == nil && response.Status == http.StatusOK {
		var parsed struct {
			Commands []waitingCommand `json:"commands"`
		}

		if json.Unmarshal(response.Body, &parsed) == nil {
			for _, command := range parsed.Commands {
				c.run(ctx, command)
			}
		}
	}

	notes, err := askResponder(c.Socket, responderRequest{Op: "notes"})
	if err != nil || len(notes.Notes) == 0 {
		return
	}

	var done []string
	for _, note := range notes.Notes {
		if c.report(ctx, note.Command, "undone", note.Message, nil) {
			done = append(done, note.ID)
		}
	}

	if len(done) > 0 {
		_, _ = askResponder(c.Socket, responderRequest{Op: "ack", IDs: done})
	}
}

// run hands one command to the helper and reports the outcome. The courier
// does not look inside the command or judge it; the helper does all checking.
func (c *courier) run(ctx context.Context, command waitingCommand) {
	if _, waiting := c.unreported[command.ID]; waiting {
		return
	}

	reply, err := askResponder(c.Socket, responderRequest{
		Op: "execute", Envelope: &Envelope{Signed: command.Signed, Signature: command.Signature},
	})

	var result CommandResult

	switch {
	case err != nil:
		result = CommandResult{Outcome: "failed", Message: "the response helper did not answer: " + err.Error()}
	case reply.Result == nil:
		result = CommandResult{Outcome: "failed", Message: "the response helper gave no result"}
	default:
		result = *reply.Result
	}

	log.Printf("command %s: %s (%s)", command.ID[:8], result.Outcome, result.Message)

	if !c.report(ctx, command.ID, result.Outcome, result.Message, result.Details) {
		c.unreported[command.ID] = result // SEER will be told on a later round
	}
}

// runCourier repeats Tick on a timer until the agent shuts down.
func runCourier(ctx context.Context, client *Client, status *Status, socket string, every time.Duration) {
	c := &courier{Client: client, Status: status, Socket: socket, unreported: map[string]CommandResult{}}
	ticker := time.NewTicker(every)
	defer ticker.Stop()

	for {
		c.Tick(ctx)

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

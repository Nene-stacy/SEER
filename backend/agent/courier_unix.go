//go:build !windows

package main

import (
	"encoding/json"
	"fmt"
	"net"
	"time"
)

// askResponder sends one request to the root helper's socket. The helper
// checks who is calling (SO_PEERCRED) before it reads anything.
func askResponder(socket string, request responderRequest) (responderReply, error) {
	var reply responderReply

	conn, err := net.DialTimeout("unix", socket, 3*time.Second)
	if err != nil {
		return reply, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	if err := json.NewEncoder(conn).Encode(request); err != nil {
		return reply, err
	}
	if err := json.NewDecoder(conn).Decode(&reply); err != nil {
		return reply, err
	}
	if reply.Error != "" {
		return reply, fmt.Errorf("%s", reply.Error)
	}
	return reply, nil
}

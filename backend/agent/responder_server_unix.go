//go:build !windows

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func accountID(name string) (int, bool) {
	content, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return 0, false
	}
	for _, account := range parsePasswd(string(content)) {
		if account.Name == name {
			return account.UID, true
		}
	}
	return 0, false
}

func groupID(name string) (int, bool) {
	content, err := os.ReadFile("/etc/group")
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(content), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) > 2 && fields[0] == name {
			if id, err := strconv.Atoi(fields[2]); err == nil {
				return id, true
			}
		}
	}
	return 0, false
}

// Serve answers requests on the socket until the listener closes.
// allowed lists the user IDs that may talk to it (root and the agent).
func (r *Responder) Serve(listener net.Listener, allowed map[int]bool) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go r.handleConn(conn, allowed)
	}
}

// peerUID asks the kernel who is on the other end of the socket. The answer
// comes from the operating system (SO_PEERCRED), not from anything the caller
// says, so a process cannot pretend to be a different user.
func peerUID(conn net.Conn) (int, error) {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return -1, fmt.Errorf("not a unix connection")
	}

	raw, err := unixConn.SyscallConn()
	if err != nil {
		return -1, err
	}

	uid := -1
	var inner error

	if err := raw.Control(func(fd uintptr) {
		credentials, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if err != nil {
			inner = err
			return
		}
		uid = int(credentials.Uid)
	}); err != nil {
		return -1, err
	}

	return uid, inner
}

// handleConn serves one request. Order matters: first the caller's identity is
// checked, then the request is read (with a size limit so nobody can make us
// buffer unlimited data), then the matching operation runs.
func (r *Responder) handleConn(conn net.Conn, allowed map[int]bool) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	reply := func(value responderReply) { _ = json.NewEncoder(conn).Encode(value) }

	if len(allowed) > 0 {
		uid, err := peerUID(conn)
		if err != nil || !allowed[uid] {
			reply(responderReply{Error: "not allowed"})
			return
		}
	}

	// 64 KiB is far larger than any real command; the limit is a safety net.
	var request responderRequest
	if err := json.NewDecoder(io.LimitReader(conn, 64*1024)).Decode(&request); err != nil {
		reply(responderReply{Error: "bad request"})
		return
	}

	reply(r.handle(request))
}

// runResponder is the root helper's main loop.
func runResponder(configPath string) int {
	cfg, err := LoadResponderConfig(configPath)
	if err != nil {
		log.Print(err)
		return 1
	}

	run := execRunner{}

	firewall, err := detectFirewall(run)
	if err != nil {
		log.Print(err)
		return 1
	}

	responder, err := NewResponder(cfg, firewall, run)
	if err != nil {
		log.Print(err)
		return 1
	}

	if err := os.MkdirAll(filepath.Dir(cfg.Socket), 0o750); err != nil {
		log.Print(err)
		return 1
	}
	_ = os.Remove(cfg.Socket)

	listener, err := net.Listen("unix", cfg.Socket)
	if err != nil {
		log.Print(err)
		return 1
	}
	defer listener.Close()

	allowed := map[int]bool{0: true}
	agentUID, haveAgent := accountID("seer-agent")
	if haveAgent {
		allowed[agentUID] = true
		gid, _ := groupID("seer-agent")
		_ = os.Chown(filepath.Dir(cfg.Socket), 0, gid)
		_ = os.Chown(cfg.Socket, 0, gid)
	}
	_ = os.Chmod(filepath.Dir(cfg.Socket), 0o750)
	_ = os.Chmod(cfg.Socket, 0o660)

	responder.Reconcile()
	log.Printf("seer response helper %s ready (%s, socket %s)", version, firewall.Name(), cfg.Socket)

	go responder.Serve(listener, allowed)

	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	for {
		select {
		case <-ticker.C:
			responder.Expire()
		case <-stop:
			log.Print("response helper stopping (blocks and locks stay in place until they expire)")
			return 0
		}
	}
}

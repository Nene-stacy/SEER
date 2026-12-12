package main

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

const (
	repeatAfter      = 6 * time.Hour // the same program->destination is reported again after this
	maxSeenPairs     = 5000
	maxPerMinute     = 100
	maxHeartbeatList = 200
)

// NetworkSensor watches which ports this server has open, who it talks
// to, and whether the gateway's hardware address changes. It reports
// facts only; SEER's server decides what is suspicious.
type NetworkSensor struct {
	Out      chan<- Record
	State    *State
	Status   *Status
	Interval time.Duration

	// Replaceable in tests.
	Sockets func() ([]Socket, error)
	Owners  func(map[uint64]bool) (map[uint64]ProcInfo, bool)
	ARP     func() (map[string]ARPEntry, map[string]string)
	Now     func() time.Time
	Forget  func(map[uint64]bool)

	seen   map[string]time.Time
	window rateWindow
}

func NewNetworkSensor(out chan<- Record, state *State, status *Status, interval time.Duration) *NetworkSensor {
	attributor := NewAttributor()

	return &NetworkSensor{
		Out: out, State: state, Status: status, Interval: interval,
		Sockets: readSockets,
		Owners:  attributor.Lookup,
		Forget:  attributor.Forget,
		ARP:     readARPAndGateways,
		Now:     time.Now,
		seen:    map[string]time.Time{},
	}
}

func (n *NetworkSensor) Run(ctx context.Context) {
	ticker := time.NewTicker(n.Interval)
	defer ticker.Stop()

	for {
		n.Scan()

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func isLoopbackOrUnspecified(ip string) bool {
	parsed := net.ParseIP(ip)
	return parsed == nil || parsed.IsLoopback() || parsed.IsUnspecified()
}

// Scan does one pass over the sockets and the gateway.
func (n *NetworkSensor) Scan() {
	sockets, err := n.Sockets()
	if err != nil {
		n.Status.SetError("network monitoring: " + err.Error())
		return
	}

	tcpListenPorts := map[int]bool{}
	var listeners, connections []Socket

	for _, socket := range sockets {
		switch {
		case !socket.IsListener() && strings.HasPrefix(socket.Proto, "tcp") &&
			(socket.State == stateEstablished || socket.State == stateSynSent):
			connections = append(connections, socket)
		case socket.IsListener():
			if strings.HasPrefix(socket.Proto, "tcp") {
				tcpListenPorts[socket.LocalPort] = true
			}
			listeners = append(listeners, socket)
		}
	}

	// Only look up owners of sockets we might report.
	wanted := map[uint64]bool{}
	alive := map[uint64]bool{}

	for _, socket := range sockets {
		alive[socket.Inode] = true
	}

	for _, socket := range listeners {
		wanted[socket.Inode] = true
	}

	var outbound []Socket

	for _, socket := range connections {
		if isLoopbackOrUnspecified(socket.RemoteIP) || tcpListenPorts[socket.LocalPort] {
			continue // loopback, or someone connecting in to us
		}
		outbound = append(outbound, socket)
		wanted[socket.Inode] = true
	}

	owners, complete := n.Owners(wanted)

	attribution := "partial"
	if complete {
		attribution = "full"
	}

	n.reportListeners(listeners, owners, attribution)
	n.reportConnections(outbound, owners)
	n.reportGateway()

	if n.Forget != nil {
		n.Forget(alive)
	}
}

func (n *NetworkSensor) describe(socket Socket, owners map[uint64]ProcInfo) map[string]any {
	data := map[string]any{"user": userName(socket.UID)}

	if info, ok := owners[socket.Inode]; ok {
		if info.User != "" {
			data["user"] = info.User
		}
		data["process"] = info.Name
		data["pid"] = info.PID
		if info.Exe != "" {
			data["exe"] = info.Exe
		}
		if info.Cmdline != "" {
			data["cmdline"] = info.Cmdline
		}
		if info.SHA256 != "" {
			data["sha256"] = info.SHA256
		}
	}

	return data
}

func listenerKey(socket Socket) string {
	return fmt.Sprintf("%s|%s|%d", socket.Proto, socket.LocalIP, socket.LocalPort)
}

func (n *NetworkSensor) reportListeners(listeners []Socket, owners map[uint64]ProcInfo, attribution string) {
	byKey := map[string]Socket{}
	var keys []string
	var summary []Listener

	for _, socket := range listeners {
		key := listenerKey(socket)

		if _, dup := byKey[key]; dup {
			continue
		}

		byKey[key] = socket
		keys = append(keys, key)

		item := Listener{Proto: socket.Proto, Address: socket.LocalIP, Port: socket.LocalPort, User: userName(socket.UID)}
		if info, ok := owners[socket.Inode]; ok {
			item.Process = info.Name
			if info.User != "" {
				item.User = info.User
			}
		}
		summary = append(summary, item)
	}

	sort.Slice(summary, func(i, j int) bool {
		if summary[i].Port != summary[j].Port {
			return summary[i].Port < summary[j].Port
		}
		return summary[i].Proto < summary[j].Proto
	})

	if len(summary) > maxHeartbeatList {
		summary = summary[:maxHeartbeatList]
	}

	n.Status.SetNetwork(summary, attribution)

	// Short-lived UDP sockets on high ports are ordinary (DNS clients,
	// time sync); only report ones on well-known ports and every TCP one.
	var candidates []string
	for _, key := range keys {
		socket := byKey[key]
		if strings.HasPrefix(socket.Proto, "udp") && (socket.LocalPort >= 32768 || isLoopbackOrUnspecified(socket.LocalIP) && socket.LocalIP != "0.0.0.0" && socket.LocalIP != "::") {
			continue
		}
		candidates = append(candidates, key)
	}

	fresh, _ := n.State.LearnListeners(candidates)

	for _, key := range fresh {
		socket := byKey[key]
		data := n.describe(socket, owners)
		data["proto"] = socket.Proto
		data["address"] = socket.LocalIP
		data["port"] = socket.LocalPort

		n.emit("listening_port_opened", key, data)
	}
}

func (n *NetworkSensor) reportConnections(outbound []Socket, owners map[uint64]ProcInfo) {
	now := n.Now()

	// Forget old pairs so memory stays bounded and a long-lived
	// connection is reported again after a while.
	if len(n.seen) >= maxSeenPairs {
		for key, at := range n.seen {
			if now.Sub(at) > repeatAfter {
				delete(n.seen, key)
			}
		}
	}

	for _, socket := range outbound {
		data := n.describe(socket, owners)

		process, _ := data["process"].(string)
		state := "established"
		if socket.State == stateSynSent {
			state = "attempt"
		}

		key := fmt.Sprintf("%s|%s|%d|%s", process, socket.RemoteIP, socket.RemotePort, state)

		if at, ok := n.seen[key]; ok && now.Sub(at) < repeatAfter {
			continue
		}

		if len(n.seen) >= maxSeenPairs {
			n.Status.TelemetryDropped.Add(1)
			continue
		}

		data["proto"] = socket.Proto
		data["local_ip"] = socket.LocalIP
		data["local_port"] = socket.LocalPort
		data["remote_ip"] = socket.RemoteIP
		data["remote_port"] = socket.RemotePort
		data["state"] = state

		if n.emit("network_connection", key, data) {
			n.seen[key] = now
		}
	}
}

func (n *NetworkSensor) reportGateway() {
	arp, gateways := n.ARP()

	for ip := range gateways {
		entry, ok := arp[ip]
		if !ok || !entry.Complete {
			continue
		}

		old, known := n.State.Gateway(ip)

		if !known {
			n.State.SetGateway(ip, entry.MAC)
			continue
		}

		if old == entry.MAC {
			continue
		}

		n.State.SetGateway(ip, entry.MAC)
		n.emit("arp_gateway_changed", ip+"|"+entry.MAC, map[string]any{
			"gateway_ip": ip, "old_mac": old, "new_mac": entry.MAC, "interface": entry.Interface,
		})
	}
}

// emit queues one observation without ever blocking the sensor.
func (n *NetworkSensor) emit(kind, key string, data map[string]any) bool {
	return emitObservation(n.Out, n.Status, &n.window, n.Now(), kind, key, data)
}

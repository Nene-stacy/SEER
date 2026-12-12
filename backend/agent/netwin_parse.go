package main

// Reading the tables Windows' IP Helper API returns: TCP and UDP sockets
// with their owning process (what Sysmon event 3 and netstat -ano show),
// the ARP cache and the routing table. Plain byte parsing with no build tag,
// so it is tested on any machine; netwin_windows.go makes the calls.
//
// Every table is a 32-bit row count followed by fixed-size rows. Ports are
// stored in network byte order in the low two bytes of a 32-bit field;
// IPv4 addresses are four bytes in network order.

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
)

// Windows TCP states (MIB_TCP_STATE).
const (
	winTCPListen      = 2
	winTCPSynSent     = 3
	winTCPEstablished = 5
)

// Row sizes, from the Windows SDK structures.
const (
	tcp4RowSize    = 24 // MIB_TCPROW_OWNER_PID
	tcp6RowSize    = 56 // MIB_TCP6ROW_OWNER_PID
	udp4RowSize    = 12 // MIB_UDPROW_OWNER_PID
	udp6RowSize    = 28 // MIB_UDP6ROW_OWNER_PID
	ipNetRowSize   = 24 // MIB_IPNETROW
	ipRouteRowSize = 56 // MIB_IPFORWARDROW
)

// mapTCPState translates to the Linux numbers the network sensor uses.
func mapTCPState(state uint32) int {
	switch state {
	case winTCPListen:
		return stateListen
	case winTCPEstablished:
		return stateEstablished
	case winTCPSynSent:
		return stateSynSent
	}
	return 0 // closing, time-wait, ...: not reported
}

func netPort(field []byte) int { return int(field[0])<<8 | int(field[1]) }

func rows(buffer []byte, size int) (int, error) {
	if len(buffer) < 4 {
		return 0, fmt.Errorf("table too short")
	}
	count := int(binary.LittleEndian.Uint32(buffer))
	if count < 0 || 4+count*size > len(buffer) {
		return 0, fmt.Errorf("table says %d rows but holds %d bytes", count, len(buffer))
	}
	return count, nil
}

// The owning process ID stands in for the Linux socket inode: it is what
// the owner lookup is keyed by. UID is -1, "not known"; the owner lookup
// supplies the account name.

func parseTCP4Table(buffer []byte) ([]Socket, error) {
	count, err := rows(buffer, tcp4RowSize)
	if err != nil {
		return nil, err
	}
	sockets := make([]Socket, 0, count)
	for i := 0; i < count; i++ {
		row := buffer[4+i*tcp4RowSize:]
		sockets = append(sockets, Socket{
			Proto:      "tcp",
			State:      mapTCPState(binary.LittleEndian.Uint32(row[0:4])),
			LocalIP:    net.IP(row[4:8]).String(),
			LocalPort:  netPort(row[8:12]),
			RemoteIP:   net.IP(row[12:16]).String(),
			RemotePort: netPort(row[16:20]),
			Inode:      uint64(binary.LittleEndian.Uint32(row[20:24])),
			UID:        -1,
		})
	}
	return sockets, nil
}

func parseTCP6Table(buffer []byte) ([]Socket, error) {
	count, err := rows(buffer, tcp6RowSize)
	if err != nil {
		return nil, err
	}
	sockets := make([]Socket, 0, count)
	for i := 0; i < count; i++ {
		row := buffer[4+i*tcp6RowSize:]
		sockets = append(sockets, Socket{
			Proto:      "tcp6",
			LocalIP:    net.IP(append([]byte(nil), row[0:16]...)).String(),
			LocalPort:  netPort(row[20:24]),
			RemoteIP:   net.IP(append([]byte(nil), row[24:40]...)).String(),
			RemotePort: netPort(row[44:48]),
			State:      mapTCPState(binary.LittleEndian.Uint32(row[48:52])),
			Inode:      uint64(binary.LittleEndian.Uint32(row[52:56])),
			UID:        -1,
		})
	}
	return sockets, nil
}

// UDP sockets have no state; a bound one is how UDP "listens".
func parseUDP4Table(buffer []byte) ([]Socket, error) {
	count, err := rows(buffer, udp4RowSize)
	if err != nil {
		return nil, err
	}
	sockets := make([]Socket, 0, count)
	for i := 0; i < count; i++ {
		row := buffer[4+i*udp4RowSize:]
		sockets = append(sockets, Socket{
			Proto: "udp", State: stateUDPBound,
			LocalIP: net.IP(row[0:4]).String(), LocalPort: netPort(row[4:8]),
			RemoteIP: "0.0.0.0", Inode: uint64(binary.LittleEndian.Uint32(row[8:12])), UID: -1,
		})
	}
	return sockets, nil
}

func parseUDP6Table(buffer []byte) ([]Socket, error) {
	count, err := rows(buffer, udp6RowSize)
	if err != nil {
		return nil, err
	}
	sockets := make([]Socket, 0, count)
	for i := 0; i < count; i++ {
		row := buffer[4+i*udp6RowSize:]
		sockets = append(sockets, Socket{
			Proto: "udp6", State: stateUDPBound,
			LocalIP: net.IP(append([]byte(nil), row[0:16]...)).String(), LocalPort: netPort(row[20:24]),
			RemoteIP: "::", Inode: uint64(binary.LittleEndian.Uint32(row[24:28])), UID: -1,
		})
	}
	return sockets, nil
}

// parseIPNetTable reads the ARP cache (MIB_IPNETTABLE).
func parseIPNetTable(buffer []byte) (map[string]ARPEntry, error) {
	count, err := rows(buffer, ipNetRowSize)
	if err != nil {
		return nil, err
	}
	entries := map[string]ARPEntry{}
	for i := 0; i < count; i++ {
		row := buffer[4+i*ipNetRowSize:]
		index := binary.LittleEndian.Uint32(row[0:4])
		length := int(binary.LittleEndian.Uint32(row[4:8]))
		kind := binary.LittleEndian.Uint32(row[20:24]) // 3 dynamic, 4 static
		if length > 8 {
			length = 8
		}
		ip := net.IP(row[16:20]).String()
		entries[ip] = ARPEntry{
			IP:        ip,
			MAC:       net.HardwareAddr(row[8 : 8+length]).String(),
			Interface: strconv.FormatUint(uint64(index), 10),
			Complete:  (kind == 3 || kind == 4) && length == 6,
		}
	}
	return entries, nil
}

// parseRouteTable returns the default gateways (route 0.0.0.0/0) and the
// interface each is reached through (MIB_IPFORWARDTABLE).
func parseRouteTable(buffer []byte) (map[string]string, error) {
	count, err := rows(buffer, ipRouteRowSize)
	if err != nil {
		return nil, err
	}
	gateways := map[string]string{}
	for i := 0; i < count; i++ {
		row := buffer[4+i*ipRouteRowSize:]
		dest := binary.LittleEndian.Uint32(row[0:4])
		mask := binary.LittleEndian.Uint32(row[4:8])
		hop := net.IP(row[12:16])
		if dest == 0 && mask == 0 && !hop.IsUnspecified() {
			gateways[hop.String()] = strconv.FormatUint(uint64(binary.LittleEndian.Uint32(row[16:20])), 10)
		}
	}
	return gateways, nil
}

// baseName is the program name from a Windows path.
func baseName(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '\\' || path[i] == '/' {
			return path[i+1:]
		}
	}
	return path
}

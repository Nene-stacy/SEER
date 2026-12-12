package main

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func timeNowForTest() time.Time { return time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC) }

// Tables laid out exactly as Windows returns them.

func table(rows ...[]byte) []byte {
	buffer := make([]byte, 4)
	binary.LittleEndian.PutUint32(buffer, uint32(len(rows)))
	for _, row := range rows {
		buffer = append(buffer, row...)
	}
	return buffer
}

func u32(v uint32) []byte { b := make([]byte, 4); binary.LittleEndian.PutUint32(b, v); return b }

// portField is a 32-bit field with the port in network order in its low bytes.
func portField(port int) []byte { return []byte{byte(port >> 8), byte(port), 0, 0} }

func tcp4Row(state uint32, local string, lport int, remote string, rport int, pid uint32) []byte {
	var row []byte
	row = append(row, u32(state)...)
	row = append(row, net.ParseIP(local).To4()...)
	row = append(row, portField(lport)...)
	row = append(row, net.ParseIP(remote).To4()...)
	row = append(row, portField(rport)...)
	row = append(row, u32(pid)...)
	return row
}

func TestParseTCP4TableMatchesNetstat(t *testing.T) {
	sockets, err := parseTCP4Table(table(
		tcp4Row(winTCPListen, "0.0.0.0", 3389, "0.0.0.0", 0, 1044),
		tcp4Row(winTCPEstablished, "192.168.1.20", 50321, "203.0.113.9", 4444, 7312),
		tcp4Row(winTCPSynSent, "192.168.1.20", 50322, "198.51.100.7", 443, 7312),
		tcp4Row(11, "192.168.1.20", 50100, "93.184.216.34", 443, 900), // TIME_WAIT
	))
	if err != nil {
		t.Fatal(err)
	}
	if len(sockets) != 4 {
		t.Fatalf("got %d sockets", len(sockets))
	}

	listen, out, attempt, closing := sockets[0], sockets[1], sockets[2], sockets[3]
	if !listen.IsListener() || listen.LocalPort != 3389 || listen.Inode != 1044 || listen.Proto != "tcp" {
		t.Fatalf("listener wrong: %+v", listen)
	}
	if out.State != stateEstablished || out.RemoteIP != "203.0.113.9" || out.RemotePort != 4444 || out.LocalPort != 50321 || out.Inode != 7312 {
		t.Fatalf("connection wrong: %+v", out)
	}
	if attempt.State != stateSynSent {
		t.Fatalf("SYN_SENT not mapped: %+v", attempt)
	}
	if closing.State != 0 {
		t.Fatalf("TIME_WAIT should not be reportable: %+v", closing)
	}
	if out.UID != -1 || userName(out.UID) != "" {
		t.Fatal("Windows sockets carry no numeric user")
	}
}

func TestParseTCP6Table(t *testing.T) {
	var row []byte
	row = append(row, net.ParseIP("2001:db8::20")...)
	row = append(row, u32(0)...)
	row = append(row, portField(50500)...)
	row = append(row, net.ParseIP("2001:db8:ffff::9")...)
	row = append(row, u32(0)...)
	row = append(row, portField(8080)...)
	row = append(row, u32(winTCPEstablished)...)
	row = append(row, u32(512)...)

	sockets, err := parseTCP6Table(table(row))
	if err != nil {
		t.Fatal(err)
	}
	s := sockets[0]
	if s.Proto != "tcp6" || s.LocalIP != "2001:db8::20" || s.RemoteIP != "2001:db8:ffff::9" || s.RemotePort != 8080 || s.State != stateEstablished || s.Inode != 512 {
		t.Fatalf("got %+v", s)
	}
}

func TestParseUDPTablesAreListeners(t *testing.T) {
	row := append(append(append([]byte{}, net.ParseIP("0.0.0.0").To4()...), portField(53)...), u32(2200)...)
	sockets, err := parseUDP4Table(table(row))
	if err != nil {
		t.Fatal(err)
	}
	if !sockets[0].IsListener() || sockets[0].LocalPort != 53 || sockets[0].Inode != 2200 {
		t.Fatalf("got %+v", sockets[0])
	}

	row6 := append(append(append(append([]byte{}, net.ParseIP("::").To16()...), u32(0)...), portField(5353)...), u32(77)...)
	sockets, err = parseUDP6Table(table(row6))
	if err != nil || sockets[0].Proto != "udp6" || sockets[0].LocalPort != 5353 {
		t.Fatalf("got %+v err=%v", sockets, err)
	}
}

func TestTruncatedTablesAreRefusedNotRead(t *testing.T) {
	buffer := table(tcp4Row(winTCPListen, "0.0.0.0", 80, "0.0.0.0", 0, 1))
	binary.LittleEndian.PutUint32(buffer, 50) // claims 50 rows, holds one
	if _, err := parseTCP4Table(buffer); err == nil {
		t.Fatal("a table claiming more rows than it holds must be refused")
	}
	if _, err := parseTCP4Table([]byte{1, 2}); err == nil {
		t.Fatal("a too-short buffer must be refused")
	}
}

func TestParseARPAndRoutesFindTheGateway(t *testing.T) {
	arpRow := func(index uint32, mac []byte, ip string, kind uint32) []byte {
		var row []byte
		row = append(row, u32(index)...)
		row = append(row, u32(uint32(len(mac)))...)
		physical := make([]byte, 8)
		copy(physical, mac)
		row = append(row, physical...)
		row = append(row, net.ParseIP(ip).To4()...)
		row = append(row, u32(kind)...)
		return row
	}
	arp, err := parseIPNetTable(table(
		arpRow(12, []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}, "192.168.1.1", 3),
		arpRow(12, []byte{}, "192.168.1.99", 2), // invalid entry
	))
	if err != nil {
		t.Fatal(err)
	}
	if gw := arp["192.168.1.1"]; !gw.Complete || gw.MAC != "00:11:22:33:44:55" || gw.Interface != "12" {
		t.Fatalf("gateway entry wrong: %+v", gw)
	}
	if arp["192.168.1.99"].Complete {
		t.Fatal("an invalid ARP entry must not count as complete")
	}

	routeRow := func(dest, mask, hop string, iface uint32) []byte {
		row := make([]byte, ipRouteRowSize)
		copy(row[0:4], net.ParseIP(dest).To4())
		copy(row[4:8], net.ParseIP(mask).To4())
		copy(row[12:16], net.ParseIP(hop).To4())
		binary.LittleEndian.PutUint32(row[16:20], iface)
		return row
	}
	gateways, err := parseRouteTable(table(
		routeRow("0.0.0.0", "0.0.0.0", "192.168.1.1", 12),
		routeRow("192.168.1.0", "255.255.255.0", "0.0.0.0", 12), // on-link
	))
	if err != nil {
		t.Fatal(err)
	}
	if len(gateways) != 1 || gateways["192.168.1.1"] != "12" {
		t.Fatalf("gateways = %v", gateways)
	}
}

func TestWindowsSocketsDriveTheSameSensorLogic(t *testing.T) {
	// The shared sensor, fed Windows-shaped sockets and owners.
	out := make(chan Record, 20)
	sensor := &NetworkSensor{
		Out: out, State: LoadState(t.TempDir()), Status: NewStatus(),
		Sockets: func() ([]Socket, error) {
			return parseTCP4Table(table(tcp4Row(winTCPEstablished, "192.168.1.20", 50321, "203.0.113.9", 4444, 7312)))
		},
		Owners: func(map[uint64]bool) (map[uint64]ProcInfo, bool) {
			return map[uint64]ProcInfo{7312: {
				PID: 7312, Name: "rundll32.exe", Exe: `C:\Windows\System32\rundll32.exe`,
				Cmdline: `rundll32.exe C:\Users\bob\AppData\Local\Temp\x.dll,Start`, User: `CORP\bob`, UID: -1,
				SHA256: "abc123",
			}}, true
		},
		ARP:  func() (map[string]ARPEntry, map[string]string) { return nil, nil },
		Now:  timeNowForTest,
		seen: map[string]time.Time{},
	}
	sensor.Scan()

	record := <-out
	if record.Type != "network_connection" || record.Data["process"] != "rundll32.exe" || record.Data["user"] != `CORP\bob` ||
		record.Data["remote_ip"] != "203.0.113.9" || record.Data["remote_port"] != 4444 || record.Data["sha256"] != "abc123" {
		t.Fatalf("observation wrong: %+v", record.Data)
	}
}

func TestBaseName(t *testing.T) {
	if baseName(`C:\Windows\System32\cmd.exe`) != "cmd.exe" || baseName("svc") != "svc" {
		t.Fatal("baseName")
	}
}

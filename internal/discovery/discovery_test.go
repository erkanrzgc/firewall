//go:build linux

package discovery

import (
	"net/netip"
	"strings"
	"testing"
)

func TestParsePorts(t *testing.T) {
	ports, err := ParsePorts("22,80,443-445,80")
	if err != nil {
		t.Fatal(err)
	}
	expected := []uint16{22, 80, 443, 444, 445}
	if len(ports) != len(expected) {
		t.Fatalf("unexpected ports: %v", ports)
	}
	for i := range ports {
		if ports[i] != expected[i] {
			t.Fatalf("unexpected ports: %v", ports)
		}
	}
}

func TestParseProcNet(t *testing.T) {
	input := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345
`
	sockets, err := parseProcNet(strings.NewReader(input), "tcp", "ipv4", true, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(sockets) != 1 || sockets[0].LocalAddress != "127.0.0.1" || sockets[0].LocalPort != 8080 || sockets[0].State != "listen" {
		t.Fatalf("unexpected socket: %+v", sockets)
	}
}

func TestParseIPv4TCPMetadata(t *testing.T) {
	frame := make([]byte, 14+20+20)
	frame[12], frame[13] = 0x08, 0x00
	ip := frame[14:]
	ip[0] = 0x45
	ip[9] = 6
	copy(ip[12:16], []byte{192, 0, 2, 1})
	copy(ip[16:20], []byte{198, 51, 100, 2})
	tcp := ip[20:]
	tcp[0], tcp[1] = 0x30, 0x39
	tcp[2], tcp[3] = 0x01, 0xbb
	tcp[13] = 0x12
	packet, ok := parseEthernetPacket(frame)
	if !ok {
		t.Fatal("expected packet")
	}
	if packet.Protocol != "tcp" || packet.SourcePort != 12345 || packet.DestPort != 443 || packet.TCPFlags != "ACK,SYN" {
		t.Fatalf("unexpected packet: %+v", packet)
	}
}

func TestParseIPv6WithExtensionHeaders(t *testing.T) {
	// Ethernet + IPv6 + Hop-by-Hop (8 bytes) + Routing (16 bytes) + TCP.
	frame := make([]byte, 14+40+8+16+20)
	frame[12], frame[13] = 0x86, 0xdd
	ip := frame[14:]
	ip[0] = 0x60
	ip[6] = 0 // next header: hop-by-hop
	copy(ip[8:24], netip.MustParseAddr("2001:db8::1").AsSlice())
	copy(ip[24:40], netip.MustParseAddr("2001:db8::2").AsSlice())
	// Hop-by-hop: next=43 (routing), hdr-ext-len=0 -> 8 bytes.
	hb := ip[40:]
	hb[0], hb[1] = 43, 0
	// Routing: next=6 (tcp), hdr-ext-len=1 -> 16 bytes.
	rt := ip[48:]
	rt[0], rt[1] = 6, 1
	tcp := ip[64:]
	tcp[0], tcp[1] = 0x30, 0x39
	tcp[2], tcp[3] = 0x01, 0xbb
	packet, ok := parseEthernetPacket(frame)
	if !ok {
		t.Fatal("expected packet")
	}
	if packet.Protocol != "tcp" || packet.SourcePort != 12345 || packet.DestPort != 443 {
		t.Fatalf("unexpected packet: %+v", packet)
	}
}

func TestParseEthernetQinQVlan(t *testing.T) {
	// Ethernet + outer 0x88a8 + inner 0x8100 + IPv4.
	frame := make([]byte, 14+4+4+20)
	frame[12], frame[13] = 0x88, 0xa8
	frame[16], frame[17] = 0x81, 0x00
	frame[20], frame[21] = 0x08, 0x00
	ip := frame[22:]
	ip[0] = 0x45
	ip[9] = 6
	copy(ip[12:16], []byte{192, 0, 2, 1})
	copy(ip[16:20], []byte{198, 51, 100, 2})
	packet, ok := parseEthernetPacket(frame)
	if !ok {
		t.Fatal("expected packet")
	}
	if packet.Family != "ipv4" || packet.Source != "192.0.2.1" || packet.Destination != "198.51.100.2" {
		t.Fatalf("unexpected packet: %+v", packet)
	}
}

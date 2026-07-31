//go:build linux

package discovery

import (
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

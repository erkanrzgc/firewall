//go:build linux

package discovery

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

const ethPAll = 0x0003

func capture(ctx context.Context, options CaptureOptions, emit func(Packet) error) error {
	if options.Count <= 0 {
		options.Count = 100
	}
	if options.Count > 10000 {
		return fmt.Errorf("packet count cannot exceed 10000")
	}
	if options.Duration <= 0 {
		options.Duration = 30 * time.Second
	}
	if options.Duration > 15*time.Minute {
		return fmt.Errorf("capture duration cannot exceed 15 minutes")
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(ethPAll)))
	if err != nil {
		return fmt.Errorf("open metadata capture socket (root or CAP_NET_RAW required): %w", err)
	}
	defer syscall.Close(fd)
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 0, Usec: 250000}); err != nil {
		return err
	}
	if options.Interface != "" {
		iface, err := net.InterfaceByName(options.Interface)
		if err != nil {
			return fmt.Errorf("resolve interface: %w", err)
		}
		if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(ethPAll), Ifindex: iface.Index}); err != nil {
			return fmt.Errorf("bind capture interface: %w", err)
		}
	}
	deadline := time.Now().Add(options.Duration)
	buffer := make([]byte, 65536)
	names := map[int]string{}
	emitted := 0
	for emitted < options.Count && time.Now().Before(deadline) {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, address, err := syscall.Recvfrom(fd, buffer, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
				continue
			}
			return fmt.Errorf("receive packet metadata: %w", err)
		}
		packet, ok := parseEthernetPacket(buffer[:n])
		if !ok {
			continue
		}
		packet.Time = time.Now().UTC()
		packet.Length = n
		if link, ok := address.(*syscall.SockaddrLinklayer); ok {
			if name, exists := names[link.Ifindex]; exists {
				packet.Interface = name
			} else if iface, err := net.InterfaceByIndex(link.Ifindex); err == nil {
				packet.Interface = iface.Name
				names[link.Ifindex] = iface.Name
			}
		}
		if err := emit(packet); err != nil {
			return err
		}
		emitted++
	}
	return nil
}

func parseEthernetPacket(data []byte) (Packet, bool) {
	if len(data) < 14 {
		return Packet{}, false
	}
	offset := 14
	etherType := binary.BigEndian.Uint16(data[12:14])
	for etherType == 0x8100 || etherType == 0x88a8 {
		if len(data) < offset+4 {
			return Packet{}, false
		}
		etherType = binary.BigEndian.Uint16(data[offset+2 : offset+4])
		offset += 4
	}
	switch etherType {
	case 0x0800:
		return parseIPv4(data[offset:])
	case 0x86dd:
		return parseIPv6(data[offset:])
	default:
		return Packet{}, false
	}
}

func parseIPv4(data []byte) (Packet, bool) {
	if len(data) < 20 || data[0]>>4 != 4 {
		return Packet{}, false
	}
	headerLength := int(data[0]&0x0f) * 4
	if headerLength < 20 || len(data) < headerLength {
		return Packet{}, false
	}
	packet := Packet{
		Family:      "ipv4",
		Source:      netip.AddrFrom4([4]byte(data[12:16])).String(),
		Destination: netip.AddrFrom4([4]byte(data[16:20])).String(),
	}
	parseTransport(&packet, data[9], data[headerLength:])
	return packet, true
}

func parseIPv6(data []byte) (Packet, bool) {
	if len(data) < 40 || data[0]>>4 != 6 {
		return Packet{}, false
	}
	var source, destination [16]byte
	copy(source[:], data[8:24])
	copy(destination[:], data[24:40])
	packet := Packet{
		Family:      "ipv6",
		Source:      netip.AddrFrom16(source).String(),
		Destination: netip.AddrFrom16(destination).String(),
	}
	protocol, transport := parseIPv6Transport(data[6], data[40:])
	parseTransport(&packet, protocol, transport)
	return packet, true
}

// parseIPv6Transport walks IPv6 extension headers (RFC 8200) to locate the
// transport-layer header. The AH header (51) is the last extension header we
// can safely skip; ESP (50) carries no length field and is terminal here.
func parseIPv6Transport(protocol byte, data []byte) (byte, []byte) {
	for {
		switch protocol {
		case 0, 43, 60:
			if len(data) < 2 {
				return protocol, nil
			}
			length := (int(data[1]) + 1) * 8
			if length < 8 || len(data) < length {
				return protocol, nil
			}
			protocol, data = data[0], data[length:]
		case 44:
			if len(data) < 8 {
				return protocol, nil
			}
			protocol, data = data[0], data[8:]
		case 51:
			if len(data) < 2 {
				return protocol, nil
			}
			length := (int(data[1]) + 2) * 4
			if length < 12 || len(data) < length {
				return protocol, nil
			}
			protocol, data = data[0], data[length:]
		default:
			return protocol, data
		}
	}
}

func parseTransport(packet *Packet, protocol byte, data []byte) {
	switch protocol {
	case 6:
		packet.Protocol = "tcp"
		if len(data) >= 14 {
			packet.SourcePort = binary.BigEndian.Uint16(data[0:2])
			packet.DestPort = binary.BigEndian.Uint16(data[2:4])
			packet.TCPFlags = tcpFlags(data[13])
		}
	case 17:
		packet.Protocol = "udp"
		if len(data) >= 4 {
			packet.SourcePort = binary.BigEndian.Uint16(data[0:2])
			packet.DestPort = binary.BigEndian.Uint16(data[2:4])
		}
	case 1:
		packet.Protocol = "icmp"
	case 58:
		packet.Protocol = "icmpv6"
	default:
		packet.Protocol = fmt.Sprintf("ip-%d", protocol)
	}
}

func tcpFlags(value byte) string {
	flags := []struct {
		bit  byte
		name string
	}{
		{0x80, "CWR"}, {0x40, "ECE"}, {0x20, "URG"}, {0x10, "ACK"},
		{0x08, "PSH"}, {0x04, "RST"}, {0x02, "SYN"}, {0x01, "FIN"},
	}
	var result []string
	for _, flag := range flags {
		if value&flag.bit != 0 {
			result = append(result, flag.name)
		}
	}
	return strings.Join(result, ",")
}

func htons(value uint16) uint16 { return value<<8 | value>>8 }

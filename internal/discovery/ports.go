// Package discovery provides bounded, metadata-only host network inspection.
package discovery

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

type Socket struct {
	Protocol      string `json:"protocol" yaml:"protocol"`
	Family        string `json:"family" yaml:"family"`
	LocalAddress  string `json:"localAddress" yaml:"localAddress"`
	LocalPort     uint16 `json:"localPort" yaml:"localPort"`
	RemoteAddress string `json:"remoteAddress,omitempty" yaml:"remoteAddress,omitempty"`
	RemotePort    uint16 `json:"remotePort,omitempty" yaml:"remotePort,omitempty"`
	State         string `json:"state" yaml:"state"`
	UID           uint32 `json:"uid" yaml:"uid"`
	Inode         uint64 `json:"inode" yaml:"inode"`
	PID           int    `json:"pid,omitempty" yaml:"pid,omitempty"`
	Process       string `json:"process,omitempty" yaml:"process,omitempty"`
}

type PortOptions struct {
	ListeningOnly bool
	WithProcess   bool
	Limit         int
	ProcRoot      string
}

func Inventory(options PortOptions) ([]Socket, error) {
	if runtime.GOOS != "linux" {
		return nil, fmt.Errorf("TCP/UDP socket inventory is not available on %s", runtime.GOOS)
	}
	if options.ProcRoot == "" {
		options.ProcRoot = "/proc"
	}
	if options.Limit <= 0 {
		options.Limit = 10000
	}
	if options.Limit > 100000 {
		return nil, fmt.Errorf("socket limit cannot exceed 100000")
	}
	files := []struct {
		name     string
		protocol string
		family   string
	}{
		{"tcp", "tcp", "ipv4"},
		{"tcp6", "tcp", "ipv6"},
		{"udp", "udp", "ipv4"},
		{"udp6", "udp", "ipv6"},
	}
	var result []Socket
	for _, item := range files {
		file, err := os.Open(filepath.Join(options.ProcRoot, "net", item.name))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("open %s socket table: %w", item.name, err)
		}
		parsed, parseErr := parseProcNet(file, item.protocol, item.family, options.ListeningOnly, options.Limit-len(result))
		_ = file.Close()
		if parseErr != nil {
			return nil, fmt.Errorf("parse %s socket table: %w", item.name, parseErr)
		}
		result = append(result, parsed...)
		if len(result) >= options.Limit {
			break
		}
	}
	if options.WithProcess {
		processes := socketProcesses(options.ProcRoot)
		for i := range result {
			if process, ok := processes[result[i].Inode]; ok {
				result[i].PID = process.pid
				result[i].Process = process.name
			}
		}
	}
	return result, nil
}

func parseProcNet(reader io.Reader, protocol, family string, listeningOnly bool, limit int) ([]Socket, error) {
	if limit <= 0 {
		return nil, nil
	}
	scanner := bufio.NewScanner(reader)
	first := true
	var result []Socket
	for scanner.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 {
			continue
		}
		localAddress, localPort, err := decodeProcEndpoint(fields[1], family)
		if err != nil {
			continue
		}
		remoteAddress, remotePort, err := decodeProcEndpoint(fields[2], family)
		if err != nil {
			continue
		}
		state := socketState(protocol, fields[3])
		if listeningOnly && !isListening(protocol, state, remoteAddress, remotePort) {
			continue
		}
		uid, _ := strconv.ParseUint(fields[7], 10, 32)
		inode, _ := strconv.ParseUint(fields[9], 10, 64)
		result = append(result, Socket{
			Protocol:      protocol,
			Family:        family,
			LocalAddress:  localAddress,
			LocalPort:     localPort,
			RemoteAddress: remoteAddress,
			RemotePort:    remotePort,
			State:         state,
			UID:           uint32(uid),
			Inode:         inode,
		})
		if len(result) >= limit {
			break
		}
	}
	return result, scanner.Err()
}

func decodeProcEndpoint(value, family string) (string, uint16, error) {
	parts := strings.Split(value, ":")
	if len(parts) != 2 {
		return "", 0, fmt.Errorf("invalid endpoint")
	}
	raw, err := hex.DecodeString(parts[0])
	if err != nil {
		return "", 0, err
	}
	var address netip.Addr
	switch family {
	case "ipv4":
		if len(raw) != 4 {
			return "", 0, fmt.Errorf("invalid IPv4 length")
		}
		address = netip.AddrFrom4([4]byte{raw[3], raw[2], raw[1], raw[0]})
	case "ipv6":
		if len(raw) != 16 {
			return "", 0, fmt.Errorf("invalid IPv6 length")
		}
		var normalized [16]byte
		for i := 0; i < 16; i += 4 {
			normalized[i], normalized[i+1], normalized[i+2], normalized[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
		}
		address = netip.AddrFrom16(normalized)
	default:
		return "", 0, fmt.Errorf("unknown family")
	}
	port, err := strconv.ParseUint(parts[1], 16, 16)
	return address.String(), uint16(port), err
}

func socketState(protocol, state string) string {
	if protocol == "udp" {
		switch state {
		case "07":
			return "unconnected"
		case "01":
			return "established"
		}
	}
	states := map[string]string{
		"01": "established", "02": "syn-sent", "03": "syn-recv", "04": "fin-wait-1",
		"05": "fin-wait-2", "06": "time-wait", "07": "close", "08": "close-wait",
		"09": "last-ack", "0A": "listen", "0B": "closing", "0C": "new-syn-recv",
	}
	if value, ok := states[state]; ok {
		return value
	}
	return "unknown-" + state
}

func isListening(protocol, state, remote string, remotePort uint16) bool {
	if protocol == "tcp" {
		return state == "listen"
	}
	return remotePort == 0 && (remote == "0.0.0.0" || remote == "::")
}

type processInfo struct {
	pid  int
	name string
}

func socketProcesses(procRoot string) map[uint64]processInfo {
	result := map[uint64]processInfo{}
	directories, err := filepath.Glob(filepath.Join(procRoot, "[0-9]*", "fd"))
	if err != nil {
		return result
	}
	for _, directory := range directories {
		pid, err := strconv.Atoi(filepath.Base(filepath.Dir(directory)))
		if err != nil {
			continue
		}
		nameBytes, _ := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "comm"))
		name := strings.TrimSpace(string(nameBytes))
		entries, err := os.ReadDir(directory)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			target, err := os.Readlink(filepath.Join(directory, entry.Name()))
			if err != nil || !strings.HasPrefix(target, "socket:[") {
				continue
			}
			value := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
			inode, err := strconv.ParseUint(value, 10, 64)
			if err == nil {
				result[inode] = processInfo{pid: pid, name: name}
			}
		}
	}
	return result
}

package discovery

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ScanOptions struct {
	Target      string
	Ports       []uint16
	Timeout     time.Duration
	Concurrency int
}

type ScanResult struct {
	Address string        `json:"address" yaml:"address"`
	Port    uint16        `json:"port" yaml:"port"`
	State   string        `json:"state" yaml:"state"`
	Latency time.Duration `json:"latency" yaml:"latency"`
}

func ParsePorts(value string) ([]uint16, error) {
	if strings.TrimSpace(value) == "" {
		return nil, fmt.Errorf("ports are required")
	}
	set := make(map[uint16]struct{})
	for _, item := range strings.Split(value, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		parts := strings.Split(item, "-")
		if len(parts) > 2 {
			return nil, fmt.Errorf("invalid port range %q", item)
		}
		from, err := parsePort(parts[0])
		if err != nil {
			return nil, err
		}
		to := from
		if len(parts) == 2 {
			to, err = parsePort(parts[1])
			if err != nil {
				return nil, err
			}
			if to < from {
				return nil, fmt.Errorf("invalid descending port range %q", item)
			}
		}
		if int(to)-int(from)+1+len(set) > 1024 {
			return nil, fmt.Errorf("a scan is limited to 1024 unique ports")
		}
		for port := int(from); port <= int(to); port++ {
			set[uint16(port)] = struct{}{}
		}
	}
	result := make([]uint16, 0, len(set))
	for port := range set {
		result = append(result, port)
	}
	sort.Slice(result, func(i, j int) bool { return result[i] < result[j] })
	return result, nil
}

func parsePort(value string) (uint16, error) {
	number, err := strconv.ParseUint(value, 10, 16)
	if err != nil || number == 0 {
		return 0, fmt.Errorf("invalid port %q", value)
	}
	return uint16(number), nil
}

func ConnectScan(ctx context.Context, options ScanOptions) ([]ScanResult, error) {
	if strings.TrimSpace(options.Target) == "" {
		return nil, fmt.Errorf("target is required")
	}
	if len(options.Ports) == 0 || len(options.Ports) > 1024 {
		return nil, fmt.Errorf("scan requires between 1 and 1024 ports")
	}
	if options.Timeout <= 0 {
		options.Timeout = 750 * time.Millisecond
	}
	if options.Timeout > 5*time.Second {
		return nil, fmt.Errorf("per-port timeout cannot exceed 5 seconds")
	}
	if options.Concurrency <= 0 {
		options.Concurrency = 64
	}
	if options.Concurrency > 128 {
		return nil, fmt.Errorf("scan concurrency cannot exceed 128")
	}
	resolver := net.Resolver{}
	addresses, err := resolver.LookupHost(ctx, options.Target)
	if err != nil {
		return nil, fmt.Errorf("resolve target: %w", err)
	}
	if len(addresses) > 16 {
		addresses = addresses[:16]
	}
	type job struct {
		address string
		port    uint16
	}
	jobs := make(chan job)
	results := make(chan ScanResult, len(addresses)*len(options.Ports))
	var workers sync.WaitGroup
	for i := 0; i < options.Concurrency; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			dialer := net.Dialer{Timeout: options.Timeout}
			for item := range jobs {
				start := time.Now()
				connection, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(item.address, strconv.Itoa(int(item.port))))
				latency := time.Since(start)
				state := "closed"
				if err == nil {
					state = "open"
					_ = connection.Close()
				} else if ctx.Err() != nil {
					state = "cancelled"
				} else if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
					state = "filtered"
				}
				results <- ScanResult{Address: item.address, Port: item.port, State: state, Latency: latency}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, address := range addresses {
			for _, port := range options.Ports {
				select {
				case jobs <- job{address: address, port: port}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	go func() {
		workers.Wait()
		close(results)
	}()
	var output []ScanResult
	for result := range results {
		output = append(output, result)
	}
	sort.Slice(output, func(i, j int) bool {
		if output[i].Address == output[j].Address {
			return output[i].Port < output[j].Port
		}
		return output[i].Address < output[j].Address
	})
	if err := ctx.Err(); err != nil {
		return output, err
	}
	return output, nil
}

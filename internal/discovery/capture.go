package discovery

import (
	"context"
	"time"
)

type Packet struct {
	Time        time.Time `json:"time" yaml:"time"`
	Interface   string    `json:"interface" yaml:"interface"`
	Length      int       `json:"length" yaml:"length"`
	Family      string    `json:"family" yaml:"family"`
	Protocol    string    `json:"protocol" yaml:"protocol"`
	Source      string    `json:"source" yaml:"source"`
	SourcePort  uint16    `json:"sourcePort,omitempty" yaml:"sourcePort,omitempty"`
	Destination string    `json:"destination" yaml:"destination"`
	DestPort    uint16    `json:"destinationPort,omitempty" yaml:"destinationPort,omitempty"`
	TCPFlags    string    `json:"tcpFlags,omitempty" yaml:"tcpFlags,omitempty"`
}

type CaptureOptions struct {
	Interface string
	Count     int
	Duration  time.Duration
}

func Capture(ctx context.Context, options CaptureOptions, emit func(Packet) error) error {
	return capture(ctx, options, emit)
}

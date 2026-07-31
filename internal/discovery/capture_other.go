//go:build !linux

package discovery

import (
	"context"
	"fmt"
)

func capture(context.Context, CaptureOptions, func(Packet) error) error {
	return fmt.Errorf("metadata packet capture is not available on this platform")
}

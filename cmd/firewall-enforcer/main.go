package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/erkanrzgc/firewall/internal/enforcer"
)

func main() {
	capabilities := (enforcer.Audit{}).Capabilities(context.Background())
	if err := json.NewEncoder(os.Stdout).Encode(capabilities); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

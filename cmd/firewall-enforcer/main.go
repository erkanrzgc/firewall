package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/erkanrzgc/firewall/internal/enforcer"
)

func main() {
	name := flag.String("enforcer", "audit", "enforcement backend: audit or nftables")
	flag.Parse()
	capabilities := enforcer.New(*name).Capabilities(context.Background())
	if err := json.NewEncoder(os.Stdout).Encode(capabilities); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// Command c3gen writes the C3 resource schemas shrike-cp embeds:
//
//	go run ./internal/c3schema/c3gen CONTRACT OUT
//
// CONTRACT is dev-docs/contracts/admin-api/openapi.yaml, OUT
// internal/delivery/c3-resource-schemas.gen.json. `go generate
// ./internal/delivery` runs it; scripts/check go runs it into a
// temporary file and fails when the committed file differs.
package main

import (
	"fmt"
	"os"

	"github.com/michalmedvecky/shrike-waf/controlplane/internal/c3schema"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: c3gen CONTRACT OUT")
		os.Exit(2)
	}
	in, err := os.ReadFile(os.Args[1])
	if err == nil {
		var out []byte
		if out, err = c3schema.Extract(in); err == nil {
			err = os.WriteFile(os.Args[2], out, 0o644)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "c3gen:", err)
		os.Exit(1)
	}
}

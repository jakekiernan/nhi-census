// Command nhi-census inventories non-human identities and flags governance risk.
package main

import (
	"fmt"
	"os"

	"github.com/jakekiernan/nhi-census/internal/cli"
)

func main() {
	if err := cli.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

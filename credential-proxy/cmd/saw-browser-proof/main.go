package main

import (
	"fmt"
	"os"

	"github.com/validatedpatterns-sandbox/secure-agent-workspace/credential-proxy/internal/browserproof"
)

func main() {
	if err := browserproof.RunCLI(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

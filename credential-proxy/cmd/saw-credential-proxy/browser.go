package main

import "github.com/validatedpatterns-sandbox/secure-agent-workspace/credential-proxy/internal/browserproof"

func browserProof(args []string) error {
	return browserproof.RunCLI(args)
}

package main

import (
	"context"
	"errors"
	"github.com/validatedpatterns-sandbox/secure-agent-workspace/credential-proxy/internal/browserproof"
	"github.com/validatedpatterns-sandbox/secure-agent-workspace/credential-proxy/internal/cdh"
	"os/signal"
	"syscall"
)

func browserProof(args []string) error {
	if len(args) < 6 || args[0] != "--binding-json" || args[2] != "--public-config" || args[4] != "--" {
		return errors.New("BrowserProofCommandRejected")
	}
	binding, err := browserproof.Parse(args[1])
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	return browserproof.Run(ctx, binding, args[3], args[5:], cdh.New())
}

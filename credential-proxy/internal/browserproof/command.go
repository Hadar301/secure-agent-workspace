package browserproof

import (
	"context"
	"errors"
	"os/signal"
	"syscall"

	"github.com/validatedpatterns-sandbox/secure-agent-workspace/credential-proxy/internal/cdh"
)

// RunCLI accepts only the fixed browser-proof command shape.
func RunCLI(args []string) error {
	if len(args) < 6 || args[0] != "--binding-json" || args[2] != "--public-config" || args[4] != "--" {
		return errors.New("BrowserProofCommandRejected")
	}
	binding, err := Parse(args[1])
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	return Run(ctx, binding, args[3], args[5:], cdh.New())
}

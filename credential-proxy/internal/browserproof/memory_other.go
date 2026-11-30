//go:build !linux

package browserproof

import (
	"errors"
	"os"
)

func memoryFile(data []byte) (*os.File, error) {
	return nil, errors.New("BrowserProofMemoryUnavailable")
}

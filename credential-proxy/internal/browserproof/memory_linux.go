//go:build linux

package browserproof

import (
	"errors"
	"golang.org/x/sys/unix"
	"os"
)

func memoryFile(data []byte) (*os.File, error) {
	fd, err := unix.MemfdCreate("saw-browser-config", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, errors.New("BrowserProofMemoryUnavailable")
	}
	file := os.NewFile(uintptr(fd), "saw-browser-config")
	fail := func() (*os.File, error) { file.Close(); return nil, errors.New("BrowserProofMemoryUnavailable") }
	if _, err = file.Write(data); err != nil {
		return fail()
	}
	seals := unix.F_SEAL_SEAL | unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_WRITE
	if _, err = unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, seals); err != nil {
		return fail()
	}
	if _, err = file.Seek(0, 0); err != nil {
		return fail()
	}
	return file, nil
}

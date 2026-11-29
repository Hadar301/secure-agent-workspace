//go:build linux

// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

type linuxOwnershipFS struct{}
type linuxOwnershipRoot struct{ file *os.File }

func newOwnershipFS() ownershipFS { return linuxOwnershipFS{} }
func openDirectoryNoFollow(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ownershipRejected
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, ownershipRejected
	}
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if part == "" || part == "." || part == ".." {
			syscall.Close(fd)
			return nil, ownershipRejected
		}
		next, e := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		syscall.Close(fd)
		if e != nil {
			return nil, ownershipRejected
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), "verified-volume-root"), nil
}
func (linuxOwnershipFS) Open(c ownershipConfig, r ownershipRequest) (ownershipRoot, error) {
	file, err := openDirectoryNoFollow(r.StagingPath)
	if err != nil {
		return nil, ownershipRejected
	}
	root := &linuxOwnershipRoot{file: file}
	reject := func() (ownershipRoot, error) { file.Close(); return nil, ownershipRejected }
	var stat syscall.Stat_t
	var fs syscall.Statfs_t
	if syscall.Fstat(int(file.Fd()), &stat) != nil || syscall.Fstatfs(int(file.Fd()), &fs) != nil ||
		stat.Ino != 2 || stat.Mode&syscall.S_IFMT != syscall.S_IFDIR || fs.Type != 0xEF53 || fs.Flags&1 != 0 {
		return reject()
	}
	expected, lun := []int{0}, 0
	if len(c.Volumes) > 0 {
		selected, ok := c.preparedFor(r.VolumeID)
		if !ok {
			return reject()
		}
		lun = selected.LUN
		expected = nil
		for _, v := range c.Prepared {
			expected = append(expected, v.LUN)
		}
	}
	link, e := verifyDiskMountAt("/sys", "/proc/self/mountinfo", r.StagingPath, expected, lun, false)
	if e != nil {
		return reject()
	}

	raw, e := os.ReadFile(filepath.Join("/sys/class/block", link.name, "dev"))
	if e != nil {
		return reject()
	}
	dev := stat.Dev
	major := ((dev >> 8) & 0xfff) | ((dev >> 32) & 0xfffff000)
	minor := (dev & 0xff) | ((dev >> 12) & 0xffffff00)
	if strings.TrimSpace(string(raw)) != strconv.FormatUint(major, 10)+":"+strconv.FormatUint(minor, 10) {
		return reject()
	}
	return root, nil
}
func (r *linuxOwnershipRoot) Snapshot() (rootMetadata, error) {
	var st syscall.Stat_t
	if syscall.Fstat(int(r.file.Fd()), &st) != nil {
		return rootMetadata{}, ownershipRejected
	}
	return rootMetadata{st.Uid, st.Gid, uint32(st.Mode) & 07777, st.Dev, st.Ino}, nil
}
func (r *linuxOwnershipRoot) HasACL() (bool, error) {
	for _, name := range []string{"system.posix_acl_access", "system.posix_acl_default"} {
		p, err := syscall.BytePtrFromString(name)
		if err != nil {
			return false, ownershipRejected
		}
		_, _, errno := syscall.Syscall6(syscall.SYS_FGETXATTR, r.file.Fd(), uintptr(unsafe.Pointer(p)), 0, 0, 0, 0)
		if errors.Is(errno, syscall.ENODATA) {
			continue
		}
		if errno != 0 {
			return false, ownershipRejected
		}
		return true, nil
	}
	return false, nil
}
func (r *linuxOwnershipRoot) SetGroup(gid uint32) error { return r.file.Chown(-1, int(gid)) }
func (r *linuxOwnershipRoot) SetMode(mode uint32) error {
	if mode != 02770 {
		return ownershipRejected
	}
	return r.file.Chmod(os.ModeSetgid | 0770)
}
func (r *linuxOwnershipRoot) Close() error { return r.file.Close() }
func ownershipPeer(conn net.Conn) bool {
	u, ok := conn.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return false
	}
	allowed := false
	err = raw.Control(func(fd uintptr) {
		cred, e := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		allowed = e == nil && cred.Uid == 0
	})
	return err == nil && allowed
}

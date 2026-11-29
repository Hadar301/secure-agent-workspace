//go:build linux

// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestOwnershipOpenRejectsSymlinkComponents(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if os.Mkdir(target, 0755) != nil || os.Symlink(target, filepath.Join(base, "link")) != nil {
		t.Fatal("fixture failed")
	}
	for _, path := range []string{filepath.Join(base, "link"), filepath.Join(base, "link", "child"), base + "/../target"} {
		if f, e := openDirectoryNoFollow(path); e == nil {
			f.Close()
			t.Fatal("unsafe directory opened")
		}
	}
}
func TestOwnershipDescriptorChangesOnlyTheRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-only descriptor test; runs in the Linux build")
	}
	path := t.TempDir()
	if os.Chmod(path, 0755) != nil {
		t.Fatal("fixture mode failed")
	}
	child := filepath.Join(path, "child")
	if os.WriteFile(child, []byte("public-test-data"), 0600) != nil {
		t.Fatal("fixture failed")
	}
	before, e := os.Stat(child)
	if e != nil {
		t.Fatal(e)
	}
	f, e := openDirectoryNoFollow(path)
	if e != nil {
		t.Fatal(e)
	}
	root := &linuxOwnershipRoot{file: f}
	defer root.Close()
	if acl, e := root.HasACL(); e != nil || acl {
		t.Fatal("unexpected fixture ACL")
	}
	if root.SetGroup(65534) != nil || root.SetMode(02770) != nil {
		t.Fatal("descriptor mutation failed")
	}
	meta, e := root.Snapshot()
	if e != nil || meta.UID != 0 || meta.GID != 65534 || meta.Mode != 02770 {
		t.Fatal("root metadata not exact")
	}
	after, e := os.Stat(child)
	if e != nil || before.Mode() != after.Mode() || !os.SameFile(before, after) {
		t.Fatal("child metadata changed")
	}
	b, ok1 := before.Sys().(*syscall.Stat_t)
	a, ok2 := after.Sys().(*syscall.Stat_t)
	if !ok1 || !ok2 || a.Uid != b.Uid || a.Gid != b.Gid {
		t.Fatal("child ownership changed")
	}
	data, e := os.ReadFile(child)
	if e != nil || string(data) != "public-test-data" {
		t.Fatal("child content changed")
	}
}

func TestOwnershipFailureFileIsPrivateAndNeverReplacesInput(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-only diagnostic test; runs in the Linux build")
	}
	dir := t.TempDir()
	if writeOwnershipFailureAt(dir, errors.New("do-not-expose")) != nil {
		t.Fatal("safe diagnostic failed")
	}
	path := filepath.Join(dir, "ownership-failure")
	data, e := os.ReadFile(path)
	if e != nil || string(data) != "GuestOwnershipStartupFailed\n" {
		t.Fatal("diagnostic exposed input")
	}
	info, e := os.Stat(path)
	if e != nil || info.Mode().Perm() != 0600 {
		t.Fatal("diagnostic permissions changed")
	}
	if writeOwnershipFailureAt(dir, errors.New("GuestOwnershipRejected")) == nil {
		t.Fatal("existing diagnostic replaced")
	}
	if os.Remove(path) != nil || os.Symlink(filepath.Join(dir, "foreign"), path) != nil {
		t.Fatal("fixture failed")
	}
	if writeOwnershipFailureAt(dir, errors.New("GuestOwnershipRejected")) == nil {
		t.Fatal("diagnostic followed a symlink")
	}
	if _, e = os.Stat(filepath.Join(dir, "foreign")); !os.IsNotExist(e) {
		t.Fatal("foreign file touched")
	}
}

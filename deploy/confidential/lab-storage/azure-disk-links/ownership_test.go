// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func ownershipFixture() (ownershipConfig, ownershipRequest) {
	c := ownershipConfig{Registration: "0123456789abcdef", PodUID: "01234567-89ab-4cde-8fab-0123456789ab", PVName: "pvc-test",
		VolumeID: "/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/lab-rg/providers/Microsoft.Compute/disks/pvc-test",
		Driver:   "saw-ppvc-0123456789abcdef.disk.csi.saw.redhat.com"}
	return c, ownershipRequest{1, c.PodUID, c.VolumeID, "/var/lib/kubelet/plugins/kubernetes.io/csi/" + c.Driver + "/" + strings.Repeat("a", 64) + "/globalmount"}
}

type fakeOwnershipRoot struct {
	meta                     rootMetadata
	acl                      bool
	aclErr, err              error
	snapshots, groups, modes int
	changed                  bool
	delay                    time.Duration
}

func (r *fakeOwnershipRoot) Snapshot() (rootMetadata, error) {
	r.snapshots++
	if r.delay > 0 {
		time.Sleep(r.delay)
	}
	m := r.meta
	if r.changed && r.snapshots > 1 {
		m.Inode++
	}
	return m, r.err
}
func (r *fakeOwnershipRoot) HasACL() (bool, error)   { return r.acl, r.aclErr }
func (r *fakeOwnershipRoot) SetGroup(g uint32) error { r.groups++; r.meta.GID = g; return r.err }
func (r *fakeOwnershipRoot) SetMode(m uint32) error  { r.modes++; r.meta.Mode = m; return r.err }
func (r *fakeOwnershipRoot) Close() error            { return nil }

type fakeOwnershipFS struct {
	root  *fakeOwnershipRoot
	err   error
	opens int
}

func (f *fakeOwnershipFS) Open(ownershipConfig, ownershipRequest) (ownershipRoot, error) {
	f.opens++
	return f.root, f.err
}
func TestOwnershipOnlyApprovedRootMetadataChanges(t *testing.T) {
	for _, mode := range []string{"fresh", "initialized", "uid", "gid", "mode", "acl", "acl-error", "changed", "boot", "wrong-device", "subdirectory", "symlink", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			c, r := ownershipFixture()
			root := &fakeOwnershipRoot{meta: rootMetadata{0, 0, 0755, 123, 2}}
			fs := &fakeOwnershipFS{root: root}
			switch mode {
			case "initialized":
				root.meta.GID = 65534
				root.meta.Mode = 02770
			case "uid":
				root.meta.UID = 1000
			case "gid":
				root.meta.GID = 1000
			case "mode":
				root.meta.Mode = 0777
			case "acl":
				root.acl = true
			case "acl-error":
				root.aclErr = errors.New("do-not-expose")
			case "changed":
				root.changed = true
			case "boot", "wrong-device", "subdirectory", "symlink":
				fs.err = errors.New("do-not-expose")
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "timeout" {
				cancel()
			}
			result := applyOwnership(ctx, c, r, fs)
			if mode == "fresh" {
				if result != "GuestOwnershipInitialized" || root.groups != 1 || root.modes != 1 || root.meta.UID != 0 {
					t.Fatal("approved root was not initialized exactly once")
				}
				if result = applyOwnership(ctx, c, r, fs); result != "GuestOwnershipVerified" || root.groups != 1 || root.modes != 1 {
					t.Fatal("idempotent request mutated metadata")
				}
			} else if mode == "initialized" {
				if result != "GuestOwnershipVerified" || root.groups != 0 || root.modes != 0 {
					t.Fatal("initialized root changed")
				}
			} else if root.groups != 0 || root.modes != 0 || !strings.HasPrefix(result, "GuestOwnership") || strings.Contains(result, "do-not-expose") {
				t.Fatal("unsafe root changed or error exposed")
			}
		})
	}
}
func TestOwnershipIdentityAndPathFailuresNeverOpenFilesystem(t *testing.T) {
	for _, mode := range []string{"version", "pod", "volume", "driver", "registration", "traversal", "prefix", "hash", "suffix", "volume-name"} {
		c, r := ownershipFixture()
		switch mode {
		case "version":
			r.Version = 2
		case "pod":
			r.PodUID = "ffffffff-ffff-4fff-8fff-ffffffffffff"
		case "volume":
			r.VolumeID += "-foreign"
		case "driver":
			c.Driver = "foreign"
		case "registration":
			c.Registration = "foreign"
		case "traversal":
			r.StagingPath = strings.Replace(r.StagingPath, "/globalmount", "/../globalmount", 1)
		case "prefix":
			r.StagingPath = "/foreign/" + r.StagingPath
		case "hash":
			r.StagingPath = strings.Replace(r.StagingPath, strings.Repeat("a", 64), "invalid", 1)
		case "suffix":
			r.StagingPath += "/child"
		case "volume-name":
			c.PVName = "foreign"
		}
		fs := &fakeOwnershipFS{root: &fakeOwnershipRoot{}}
		if applyOwnership(context.Background(), c, r, fs) != "GuestOwnershipIdentityRejected" || fs.opens != 0 {
			t.Fatal("foreign identity reached filesystem")
		}
	}
}
func TestOwnershipWireIsClosedAndBounded(t *testing.T) {
	_, r := ownershipFixture()
	raw, _ := json.Marshal(r)
	if _, e := decodeOwnership(raw); e != nil {
		t.Fatal(e)
	}
	for _, raw := range [][]byte{
		[]byte("{}"), []byte("null"), append(append([]byte{}, raw...), []byte("{}")...),
		[]byte(strings.Replace(string(raw), "{", "{\"unknown\":true,", 1)),
		[]byte(strings.Replace(string(raw), "{", "{\"version\":1,", 1)),
		[]byte(strings.Replace(string(raw), "\"version\":1", "\"version\":\"1\"", 1)),
		[]byte(strings.Repeat(" ", 4097) + string(raw)),
	} {
		if _, e := decodeOwnership(raw); e == nil {
			t.Fatal("invalid wire input accepted")
		}
	}
}
func TestOwnershipSocketRejectsUnapprovedPeer(t *testing.T) {
	c, r := ownershipFixture()
	path := filepath.Join(t.TempDir(), "s")
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	fs := &fakeOwnershipFS{root: &fakeOwnershipRoot{meta: rootMetadata{0, 0, 0755, 1, 2}}}
	done := make(chan struct{})
	go func() {
		conn, e := l.AcceptUnix()
		if e != nil {
			return
		}
		handleOwnership(context.Background(), conn, c, fs, func(net.Conn) bool { return false })
		close(done)
	}()
	conn, e := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	_ = json.NewEncoder(conn).Encode(r)
	_ = conn.CloseWrite()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, _ = io.ReadAll(conn)
	conn.Close()
	<-done
	if fs.opens != 0 {
		t.Fatal("unapproved peer reached filesystem")
	}
}
func TestOwnershipSocketAppliesOneVersionedRequest(t *testing.T) {
	c, r := ownershipFixture()
	path := filepath.Join(t.TempDir(), "s")
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	fs := &fakeOwnershipFS{root: &fakeOwnershipRoot{meta: rootMetadata{0, 0, 0755, 1, 2}}}
	done := make(chan struct{})
	go func() {
		conn, e := l.AcceptUnix()
		if e != nil {
			return
		}
		handleOwnership(context.Background(), conn, c, fs, func(net.Conn) bool { return true })
		close(done)
	}()
	conn, e := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	if json.NewEncoder(conn).Encode(r) != nil || conn.CloseWrite() != nil {
		t.Fatal("request failed")
	}
	var reply ownershipResponse
	if json.NewDecoder(conn).Decode(&reply) != nil || reply.Version != 1 || reply.Reason != "GuestOwnershipInitialized" {
		t.Fatal("safe response failed")
	}
	<-done
}
func TestOwnershipSocketCleanupPreservesReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "socket")
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	l.SetUnlinkOnClose(false)
	info, e := os.Lstat(path)
	if e != nil {
		t.Fatal(e)
	}
	l.Close()
	if !ownedSocket(path, info) {
		t.Fatal("owned socket not identified")
	}
	if os.Remove(path) != nil || os.WriteFile(path, []byte("preserve"), 0600) != nil {
		t.Fatal("fixture failed")
	}
	if ownedSocket(path, info) {
		t.Fatal("replacement adopted")
	}
}

// Kubernetes emptyDir can retain other-write bits. Only the two measured
// root roles mount /csi. The socket itself must still be 0600.
type socketDirectoryInfo struct {
	mode os.FileMode
	uid  uint32
}

func (s socketDirectoryInfo) Name() string       { return "socket" }
func (s socketDirectoryInfo) Size() int64        { return 0 }
func (s socketDirectoryInfo) Mode() os.FileMode  { return s.mode }
func (s socketDirectoryInfo) ModTime() time.Time { return time.Time{} }
func (s socketDirectoryInfo) IsDir() bool        { return s.mode.IsDir() }
func (s socketDirectoryInfo) Sys() any           { return &syscall.Stat_t{Uid: s.uid} }
func TestOwnershipDirectoryAcceptsOwnedKubernetesEmptyDir(t *testing.T) {
	for _, mode := range []os.FileMode{os.ModeDir | 0755, os.ModeDir | 0777, os.ModeDir | os.ModeSetgid | 0777} {
		if !ownershipDirectory(socketDirectoryInfo{mode, 0}) {
			t.Fatal("root-owned emptyDir rejected")
		}
		if ownershipDirectory(socketDirectoryInfo{mode, 65534}) {
			t.Fatal("foreign directory accepted")
		}
	}
	for _, mode := range []os.FileMode{0600, os.ModeSymlink | 0777} {
		if ownershipDirectory(socketDirectoryInfo{mode, 0}) {
			t.Fatal("non-directory accepted")
		}
	}
}
func TestOwnershipStartupReasonNeverIncludesInput(t *testing.T) {
	for _, value := range []string{"do-not-expose", "token=do-not-expose", "/private/path"} {
		if startupReason(errors.New(value)) != "GuestOwnershipStartupFailed" {
			t.Fatal("raw startup error exposed")
		}
	}
	if startupReason(errors.New("GuestOwnershipSocketDirectoryRejected")) != "GuestOwnershipSocketDirectoryRejected" {
		t.Fatal("safe reason lost")
	}
}

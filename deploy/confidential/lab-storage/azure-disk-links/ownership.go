// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const ownershipSocket = "/csi/ownership.sock"

var ownershipRejected = errors.New("GuestOwnershipRejected")
var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
var labelPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,251}$`)

type ownershipConfig struct {
	Registration, PodUID, PVName, VolumeID, Driver string
	Volumes                                        []ownershipVolume
	Prepared                                       []preparedVolume
}
type ownershipRequest struct {
	Version     int    `json:"version"`
	PodUID      string `json:"podUID"`
	VolumeID    string `json:"volumeID"`
	StagingPath string `json:"stagingPath"`
}
type ownershipResponse struct {
	Version int    `json:"version"`
	Reason  string `json:"reason"`
}
type rootMetadata struct {
	UID, GID      uint32
	Mode          uint32
	Device, Inode uint64
}
type ownershipRoot interface {
	Snapshot() (rootMetadata, error)
	HasACL() (bool, error)
	SetGroup(uint32) error
	SetMode(uint32) error
	Close() error
}
type ownershipFS interface {
	Open(ownershipConfig, ownershipRequest) (ownershipRoot, error)
}

func (c ownershipConfig) valid() bool {
	if len(c.Volumes) > 0 {
		return c.validThree()
	}
	if !regexp.MustCompile(`^[a-f0-9]{16}$`).MatchString(c.Registration) || !uuidPattern.MatchString(c.PodUID) ||
		!labelPattern.MatchString(c.PVName) || strings.Contains(c.PVName, "..") ||
		c.Driver != "saw-ppvc-"+c.Registration+".disk.csi.saw.redhat.com" {
		return false
	}
	// A complete resource ID is public, measured input; never accept a name alone.
	p := strings.Split(c.VolumeID, "/")
	return len(p) == 9 && p[0] == "" && p[1] == "subscriptions" && uuidPattern.MatchString(p[2]) &&
		p[3] == "resourceGroups" && regexp.MustCompile(`^[A-Za-z0-9_.()-]{1,90}$`).MatchString(p[4]) &&
		p[5] == "providers" && p[6] == "Microsoft.Compute" && p[7] == "disks" && p[8] == c.PVName
}
func (c ownershipConfig) accepts(r ownershipRequest) bool {
	if len(c.Volumes) > 0 {
		return c.acceptsThree(r)
	}
	prefix := "/var/lib/kubelet/plugins/kubernetes.io/csi/" + c.Driver + "/"
	if !c.valid() || r.Version != 1 || r.PodUID != c.PodUID || r.VolumeID != c.VolumeID || !strings.HasPrefix(r.StagingPath, prefix) {
		return false
	}
	tail := strings.TrimPrefix(r.StagingPath, prefix)
	return regexp.MustCompile(`^[a-f0-9]{64}/globalmount$`).MatchString(tail)
}
func parseOwnership(args []string) (ownershipConfig, error) {
	var c ownershipConfig
	var volumes string
	f := flag.NewFlagSet("ownership", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&c.Registration, "registration", "", "")
	f.StringVar(&c.PodUID, "pod-uid", "", "")
	f.StringVar(&c.PVName, "pv-name", "", "")
	f.StringVar(&c.VolumeID, "volume-id", "", "")
	f.StringVar(&c.Driver, "driver", "", "")
	f.StringVar(&volumes, "volume-plan-json", "", "")
	if f.Parse(args) != nil || f.NArg() != 0 {
		return c, ownershipRejected
	}
	if volumes != "" {
		var err error
		c.Volumes, err = parseOwnershipVolumes([]byte(volumes))
		if err != nil {
			return c, ownershipRejected
		}
	}
	if !c.valid() {
		return c, ownershipRejected
	}
	return c, nil
}
func sameRoot(a, b rootMetadata) bool {
	return a.Device == b.Device && a.Inode == b.Inode && a.UID == b.UID && a.GID == b.GID && a.Mode == b.Mode
}
func applyOwnership(ctx context.Context, c ownershipConfig, r ownershipRequest, fs ownershipFS) string {
	if !c.accepts(r) {
		return "GuestOwnershipIdentityRejected"
	}
	root, err := fs.Open(c, r)
	if err != nil {
		return "GuestOwnershipMountRejected"
	}
	defer root.Close()
	before, err := root.Snapshot()
	if err != nil {
		return "GuestOwnershipMetadataUnavailable"
	}
	acl, err := root.HasACL()
	if err != nil || acl {
		return "GuestOwnershipACLRejected"
	}
	initialized := before.UID == 0 && before.GID == 65534 && before.Mode == 02770
	fresh := before.UID == 0 && before.GID == 0 && before.Mode == 0755
	if !initialized && !fresh {
		return "GuestOwnershipMetadataRejected"
	}
	again, err := root.Snapshot()
	if err != nil || !sameRoot(before, again) {
		return "GuestOwnershipChanged"
	}
	if ctx.Err() != nil {
		return "GuestOwnershipTimeout"
	}
	if initialized {
		return "GuestOwnershipVerified"
	}
	if root.SetGroup(65534) != nil {
		return "GuestOwnershipMutationFailed"
	}
	if ctx.Err() != nil {
		return "GuestOwnershipTimeout"
	}
	if root.SetMode(02770) != nil {
		return "GuestOwnershipMutationFailed"
	}
	after, err := root.Snapshot()
	if err != nil || after.Device != before.Device || after.Inode != before.Inode || after.UID != 0 || after.GID != 65534 || after.Mode != 02770 {
		return "GuestOwnershipMutationFailed"
	}
	return "GuestOwnershipInitialized"
}
func decodeOwnership(raw []byte) (ownershipRequest, error) {
	var r ownershipRequest
	if len(raw) > 4096 {
		return r, ownershipRejected
	}
	d := json.NewDecoder(strings.NewReader(string(raw)))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return r, ownershipRejected
	}
	seen := map[string]bool{}
	for d.More() {
		token, err = d.Token()
		if err != nil {
			return r, ownershipRejected
		}
		key, ok := token.(string)
		if !ok || seen[key] {
			return r, ownershipRejected
		}
		seen[key] = true
		switch key {
		case "version":
			err = d.Decode(&r.Version)
		case "podUID":
			err = d.Decode(&r.PodUID)
		case "volumeID":
			err = d.Decode(&r.VolumeID)
		case "stagingPath":
			err = d.Decode(&r.StagingPath)
		default:
			return r, ownershipRejected
		}
		if err != nil {
			return r, ownershipRejected
		}
	}
	token, err = d.Token()
	if err != nil || token != json.Delim('}') || len(seen) != 4 {
		return r, ownershipRejected
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return r, ownershipRejected
	}
	return r, nil
}
func handleOwnership(ctx context.Context, conn net.Conn, c ownershipConfig, fs ownershipFS, peer func(net.Conn) bool) bool {
	defer conn.Close()
	if conn.SetDeadline(time.Now().Add(3*time.Second)) != nil || !peer(conn) {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(conn, 4097))
	if err != nil {
		return false
	}
	r, err := decodeOwnership(raw)
	if err != nil {
		return false
	}
	op, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	result := make(chan string, 1)
	go func() { result <- applyOwnership(op, c, r, fs) }()
	reason := ""
	select {
	case reason = <-result:
	case <-op.Done():
		reason = "GuestOwnershipTimeout"
	}
	// Only finite status values cross this socket. No path or backend error does.
	_ = json.NewEncoder(conn).Encode(ownershipResponse{1, reason})
	return reason == "GuestOwnershipTimeout"
}

// The closed Pod contract mounts this emptyDir only in the two root roles.
// Kubernetes can create it as 2777. Socket mode and kernel UID checks protect
// requests; do not chmod the shared directory or require a private-dir mode.
func ownershipDirectory(info os.FileInfo) bool {
	if info == nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0
}
func startupReason(err error) string {
	var failure *diskIdentityFailure
	if errors.As(err, &failure) {
		switch failure.reason {
		case "EntryLimit", "HostLayout", "Address", "SysfsPath", "Controller", "Vendor", "Model", "BlockShape", "ClassPath", "Partition", "DeviceNode", "DuplicateLUN", "LinkDirectory", "LinkConflict", "LinkCreate":
			return "GuestOwnershipDevice" + failure.reason + "Rejected"
		default:
			return "GuestOwnershipStartupFailed"
		}
	}
	reason := err.Error()
	switch reason {
	case "GuestVolumePlanRejected", "GuestVolumePlanTimeout", "GuestVolumeDeviceSetRejected", "GuestVolumeDeviceTimeout", "GuestOwnershipSocketRejected", "GuestOwnershipSocketUnavailable", "GuestOwnershipBackendUnavailable", "GuestOwnershipServiceStopped", "GuestOwnershipSocketDirectoryRejected", "GuestOwnershipTimeout", "GuestOwnershipRejected":
		return reason
	case "LabAzureDiskIdentityRejected":
		return "GuestOwnershipDeviceIdentityRejected"
	case "LabAzureDiskProbeUnavailable":
		return "GuestOwnershipDeviceUnavailable"
	case "LabAzureDiskDiscoveryTimeout":
		return "GuestOwnershipDeviceTimeout"
	default:
		return "GuestOwnershipStartupFailed"
	}
}
func writeOwnershipFailureAt(directory string, failure error) error {
	if os.Geteuid() != 0 {
		return ownershipRejected
	}
	info, err := os.Lstat(directory)
	if err != nil || !ownershipDirectory(info) {
		return ownershipRejected
	}
	// O_EXCL never follows or replaces an existing status path.
	file, err := os.OpenFile(directory+"/ownership-failure", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return ownershipRejected
	}
	_, err = file.WriteString(startupReason(failure) + "\n")
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return ownershipRejected
	}
	return nil
}

func ownedSocket(path string, info os.FileInfo) bool {
	current, err := os.Lstat(path)
	return err == nil && current.Mode()&os.ModeSocket != 0 && os.SameFile(info, current)
}
func serveOwnership(args []string) error {
	c, err := parseOwnership(args)
	if err != nil {
		return err
	}
	if os.Geteuid() != 0 || !labelPattern.MatchString(os.Getenv("KUBE_NODE_NAME")) {
		return ownershipRejected
	}
	if len(c.Volumes) > 0 {
		var e error
		c.Prepared, e = waitPreparedVolumes(c, "/csi/volume-plan.json", 90*time.Second)
		if e != nil {
			return e
		}
		if e = prepareVolumeDevices(c); e != nil {
			return e
		}
	}
	d, err := os.Lstat("/csi")
	if err != nil || !ownershipDirectory(d) {
		return errors.New("GuestOwnershipSocketDirectoryRejected")
	}
	if _, err = os.Lstat(ownershipSocket); !errors.Is(err, os.ErrNotExist) {
		return errors.New("GuestOwnershipSocketRejected")
	}
	oldMask := syscall.Umask(0177)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: ownershipSocket, Net: "unix"})
	syscall.Umask(oldMask)
	if err != nil {
		return errors.New("GuestOwnershipSocketUnavailable")
	}
	listener.SetUnlinkOnClose(false)
	info, err := os.Lstat(ownershipSocket)
	if err != nil {
		listener.Close()
		return errors.New("GuestOwnershipSocketUnavailable")
	}
	defer func() {
		listener.Close()
		if ownedSocket(ownershipSocket, info) {
			_ = os.Remove(ownershipSocket)
		}
	}()
	if info.Mode().Perm() != 0600 {
		return errors.New("GuestOwnershipSocketUnavailable")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	command := exec.CommandContext(ctx, "/usr/bin/azurediskplugin", "--drivername="+c.Driver, "--endpoint=unix:///csi/backend.sock",
		"--nodeid="+os.Getenv("KUBE_NODE_NAME"), "--allow-empty-cloud-config=true", "--cloud-config-secret-name=", "--cloud-config-secret-namespace=",
		"--remove-not-ready-taint=false", "--never-stop-taint-removal=false", "--enable-migration-monitor=false", "--v=2")
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	if command.Start() != nil {
		return errors.New("GuestOwnershipBackendUnavailable")
	}
	stopped := make(chan error, 1)
	go func() { stopped <- command.Wait(); cancel(); listener.Close() }()
	defer func() {
		cancel()
		listener.Close()
		select {
		case <-stopped:
		case <-time.After(3 * time.Second):
		}
	}()
	go func() { <-ctx.Done(); listener.Close() }()
	fs := newOwnershipFS()
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return errors.New("GuestOwnershipServiceStopped")
			}
			return errors.New("GuestOwnershipSocketUnavailable")
		}
		// One operation at a time. A timeout stops the helper and its backend.
		done := make(chan bool, 1)
		go func() { done <- handleOwnership(ctx, conn, c, fs, ownershipPeer) }()
		select {
		case timedOut := <-done:
			if timedOut {
				return errors.New("GuestOwnershipTimeout")
			}
		case <-time.After(4 * time.Second):
			conn.Close()
			return errors.New("GuestOwnershipTimeout")
		case <-ctx.Done():
			conn.Close()
			return errors.New("GuestOwnershipServiceStopped")
		}
	}
}

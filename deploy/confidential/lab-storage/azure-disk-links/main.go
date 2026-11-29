// SPDX-License-Identifier: Apache-2.0
// Lab-only replacement for absent Azure guest udev data-disk links.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Microsoft WALinuxAgent's 66-azure-storage.rules binds scsi1 to this
// Hyper-V controller. Never use SCSI host numbering to select a data disk.
const dataController = "f8b3781b-1e82-4818-a1c3-63d806ec15bb"

var errRejected = errors.New("LabAzureDiskIdentityRejected")

// The diagnostic contains only a fixed check name. It never carries input.
type diskIdentityFailure struct{ reason string }

func (e *diskIdentityFailure) Error() string { return errRejected.Error() }
func (e *diskIdentityFailure) Unwrap() error { return errRejected }
func diskRejected(check string) error        { return &diskIdentityFailure{check} }

var address = regexp.MustCompile(`^[0-9]+:[0-9]+:[0-9]+:[0-9]+$`)
var diskName = regexp.MustCompile(`^sd[a-z]+$`)

type diskLink struct {
	lun  int
	name string
}

func within(path, root string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func controller(path, root string) (string, error) {
	for within(path, root) {
		content, err := os.ReadFile(filepath.Join(path, "device_id"))
		if err == nil {
			return strings.Trim(strings.ToLower(strings.TrimSpace(string(content))), "{}"), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", errRejected
		}
		path = filepath.Dir(path)
	}
	return "", nil
}

func scan(sys, dev string, blockDevice func(string) bool) ([]diskLink, error) {
	entries, err := os.ReadDir(filepath.Join(sys, "bus/scsi/devices"))
	if err != nil {
		return nil, errors.New("LabAzureDiskProbeUnavailable")
	}
	if len(entries) > 256 {
		return nil, diskRejected("EntryLimit")
	}
	links := []diskLink{}
	seen := map[int]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if !address.MatchString(name) {
			continue
		}
		parts := strings.Split(name, ":")
		// The vendor scans numeric hosts before its Azure-link fallback.
		// This lab remedy supports only the observed low-host layout. Reject
		// another layout rather than let that scan select a boot disk.
		host, err := strconv.Atoi(parts[0])
		if err != nil || host > 3 {
			return nil, diskRejected("HostLayout")
		}
		lun, err := strconv.Atoi(parts[3])
		if err != nil || lun > 63 {
			return nil, diskRejected("Address")
		}
		path, err := filepath.EvalSymlinks(filepath.Join(sys, "bus/scsi/devices", name))
		if err != nil || !within(path, filepath.Join(sys, "devices")) {
			return nil, diskRejected("SysfsPath")
		}
		id, err := controller(path, filepath.Join(sys, "devices"))
		if err != nil {
			return nil, diskRejected("Controller")
		}
		if id != dataController {
			continue
		} // OS, resource and unknown controllers.
		vendor, err := os.ReadFile(filepath.Join(path, "vendor"))
		if err != nil {
			return nil, diskRejected("Vendor")
		}
		model, err := os.ReadFile(filepath.Join(path, "model"))
		if err != nil || !strings.EqualFold(strings.TrimSpace(string(vendor)), "MSFT") || !strings.EqualFold(strings.TrimSpace(string(model)), "Virtual Disk") {
			return nil, diskRejected("Model")
		}
		blocks, err := os.ReadDir(filepath.Join(path, "block"))
		if err != nil || len(blocks) != 1 || !diskName.MatchString(blocks[0].Name()) {
			return nil, diskRejected("BlockShape")
		}
		disk := blocks[0].Name()
		classPath, err := filepath.EvalSymlinks(filepath.Join(sys, "class/block", disk))
		if err != nil || classPath != filepath.Join(path, "block", disk) {
			return nil, diskRejected("ClassPath")
		}
		if _, err = os.Lstat(filepath.Join(classPath, "partition")); !errors.Is(err, os.ErrNotExist) {
			return nil, diskRejected("Partition")
		}
		if !blockDevice(filepath.Join(dev, disk)) {
			return nil, diskRejected("DeviceNode")
		}
		if seen[lun] {
			return nil, diskRejected("DuplicateLUN")
		}
		seen[lun] = true
		links = append(links, diskLink{lun, disk})
	}
	return links, nil
}

func ensureDirectory(path, root string) error {
	if path != root && !within(path, root) {
		return errRejected
	}
	if path != root {
		if err := ensureDirectory(filepath.Dir(path), root); err != nil {
			return err
		}
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if err = os.Mkdir(path, 0755); err != nil {
			return errRejected
		}
		info, err = os.Lstat(path)
	}
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errRejected
	}
	return nil
}

func install(dev string, links []diskLink) error {
	dir := filepath.Join(dev, "disk/azure/scsi1")
	if err := ensureDirectory(dir, dev); err != nil {
		return diskRejected("LinkDirectory")
	}
	// Check all existing links before changing any of them.
	for _, link := range links {
		path := filepath.Join(dir, "lun"+strconv.Itoa(link.lun))
		target := filepath.Join(dev, link.name)
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			return diskRejected("LinkConflict")
		}
		current, err := os.Readlink(path)
		if err != nil || current != target {
			return diskRejected("LinkConflict")
		}
	}
	for _, link := range links {
		path := filepath.Join(dir, "lun"+strconv.Itoa(link.lun))
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			if err := os.Symlink(filepath.Join(dev, link.name), path); err != nil {
				return diskRejected("LinkCreate")
			}
		} else if err != nil {
			return diskRejected("LinkConflict")
		}
	}
	return nil
}

func isBlockDevice(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&os.ModeDevice != 0 && info.Mode()&os.ModeCharDevice == 0 && info.Mode()&os.ModeSymlink == 0
}

func run() error {
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		links, err := scan("/sys", "/dev", isBlockDevice)
		if err != nil {
			return err
		}
		if len(links) > 0 {
			return install("/dev", links)
		}
		time.Sleep(time.Second)
	}
	return errors.New("LabAzureDiskDiscoveryTimeout")
}

// verifyWorkMount reads kernel metadata only. It never opens a block device.
// The single-volume lab requires data LUN 0 and an ext4 whole-volume mount.
func verifyWorkMount(sys, mountInfo string) error {
	return verifyDiskMount(sys, mountInfo, "/work")
}

func verifyDiskMount(sys, mountInfo, target string) error {
	_, e := verifyDiskMountAt(sys, mountInfo, target, []int{0}, 0, false)
	return e
}

// Match an exact whole-volume mount and mode to its verified controller/LUN.
func verifyDiskMountAt(sys, mountInfo, target string, expected []int, lun int, readOnly bool) (diskLink, error) {
	reject := func() (diskLink, error) { return diskLink{}, errors.New("LabGuestWorkMountRejected") }
	links, e := scan(sys, "/dev", func(string) bool { return true })
	if e != nil || len(links) != len(expected) {
		return reject()
	}
	allowed := map[int]bool{}
	for _, n := range expected {
		if n < 0 || n > 63 || allowed[n] {
			return reject()
		}
		allowed[n] = true
	}
	selected := diskLink{}
	found := false
	for _, link := range links {
		if !allowed[link.lun] {
			return reject()
		}
		if link.lun == lun {
			selected = link
			found = true
		}
	}
	if !found {
		return reject()
	}
	raw, e := os.ReadFile(filepath.Join(sys, "class/block", selected.name, "dev"))
	if e != nil {
		return reject()
	}
	device := strings.TrimSpace(string(raw))
	if !regexp.MustCompile(`^[0-9]{1,5}:[0-9]{1,10}$`).MatchString(device) {
		return reject()
	}
	raw, e = os.ReadFile(mountInfo)
	if e != nil || len(raw) > 1024*1024 {
		return reject()
	}
	matches := 0
	for _, line := range strings.Split(string(raw), "\n") {
		halves := strings.SplitN(line, " - ", 2)
		if len(halves) != 2 {
			continue
		}
		fields := strings.Fields(halves[0])
		fs := strings.Fields(halves[1])
		if len(fields) < 6 || fields[4] != target {
			continue
		}
		if fields[2] != device || fields[3] != "/" || len(fs) < 1 || fs[0] != "ext4" {
			return reject()
		}
		ro, rw := false, false
		for _, option := range strings.Split(fields[5], ",") {
			if option == "rw" {
				rw = true
			}
			if option == "ro" {
				ro = true
			}
		}
		if ro == rw || ro != readOnly {
			return reject()
		}
		matches++
	}
	if matches != 1 {
		return reject()
	}
	return selected, nil
}

func main() {
	var err error
	if len(os.Args) > 1 && os.Args[1] == "--serve-ownership" {
		err = serveOwnership(os.Args[2:])
	} else if len(os.Args) == 3 && os.Args[1] == "--exercise-volumes" {
		err = exerciseGuestVolumes(os.Args[2])
	} else if len(os.Args) == 2 && os.Args[1] == "--verify-work-mount" {
		err = verifyWorkMount("/sys", "/proc/self/mountinfo")
	} else if len(os.Args) == 1 {
		err = run()
	} else {
		err = errors.New("LabAzureDiskArgumentsRejected")
	}
	if len(os.Args) == 3 && os.Args[1] == "--exercise-volumes" {
		reason := exerciseReason(os.Args[2], err)
		file, e := os.OpenFile("/dev/termination-log", os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e == nil {
			_, e = file.WriteString(reason)
			closeErr := file.Close()
			if closeErr != nil {
				e = closeErr
			}
		}
		if e != nil {
			err = errors.New("LabThreeVolumeResultUnavailable")
		}
	}
	if err != nil {
		if os.Geteuid() == 0 && (len(os.Args) == 1 || (len(os.Args) > 1 && os.Args[1] == "--serve-ownership")) {
			if writeOwnershipFailureAt("/csi", err) != nil {
				fmt.Fprintln(os.Stderr, "GuestOwnershipDiagnosticUnavailable")
			}
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Fprintln(os.Stdout, "LabAzureDiskCheckPassed")
}

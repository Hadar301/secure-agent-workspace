// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}
func fixture(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	sys := filepath.Join(root, "sys")
	dev := filepath.Join(root, "dev")
	for _, path := range []string{filepath.Join(sys, "bus/scsi/devices"), filepath.Join(sys, "class/block"), dev} {
		if err := os.MkdirAll(path, 0755); err != nil {
			t.Fatal(err)
		}
	}
	return sys, dev
}
func add(t *testing.T, sys, dev, guid, addr, name string) string {
	t.Helper()
	parent := filepath.Join(sys, "devices/vmbus", guid)
	path := filepath.Join(parent, "host0", addr)
	write(t, filepath.Join(parent, "device_id"), "{"+guid+"}\n")
	write(t, filepath.Join(path, "vendor"), "Msft\n")
	write(t, filepath.Join(path, "model"), "Virtual Disk\n")
	if err := os.MkdirAll(filepath.Join(path, "block", name), 0755); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{filepath.Join(sys, "bus/scsi/devices", addr): path, filepath.Join(sys, "class/block", name): filepath.Join(path, "block", name)} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(dev, name), "test-only-block-placeholder")
	return path
}
func TestDataControllerSelectsLowHostAndRejectsBootDisk(t *testing.T) {
	sys, dev := fixture(t)
	add(t, sys, dev, "f8b3781a-1e82-4818-a1c3-63d806ec15bb", "0:0:0:0", "sda")
	add(t, sys, dev, dataController, "1:0:0:0", "sdb")
	links, err := scan(sys, dev, func(p string) bool { return p == filepath.Join(dev, "sdb") })
	if err != nil || len(links) != 1 || links[0] != (diskLink{0, "sdb"}) {
		t.Fatal("data disk was not selected independently of host numbering", err)
	}
	if err = install(dev, links); err != nil {
		t.Fatal(err)
	}
	if err = install(dev, links); err != nil {
		t.Fatal("identical link rejected", err)
	}
	link, err := os.Readlink(filepath.Join(dev, "disk/azure/scsi1/lun0"))
	if err != nil || link != filepath.Join(dev, "sdb") {
		t.Fatal("wrong data disk link")
	}
}
func TestUnknownControllerDoesNotGuess(t *testing.T) {
	sys, dev := fixture(t)
	add(t, sys, dev, "unknown-controller", "0:0:0:0", "sda")
	links, err := scan(sys, dev, func(string) bool { return true })
	if err != nil || len(links) != 0 {
		t.Fatal("unknown controller accepted", err)
	}
}
func TestMalformedAndAmbiguousDevicesFailClosed(t *testing.T) {
	for _, mode := range []string{"vendor", "model", "partition", "multiple-blocks", "duplicate-lun", "non-block", "class-escape", "missing-id"} {
		t.Run(mode, func(t *testing.T) {
			sys, dev := fixture(t)
			path := add(t, sys, dev, dataController, "1:0:0:0", "sdb")
			probe := func(string) bool { return true }
			switch mode {
			case "vendor":
				write(t, filepath.Join(path, "vendor"), "private-value")
			case "model":
				write(t, filepath.Join(path, "model"), "private-value")
			case "partition":
				write(t, filepath.Join(path, "block/sdb/partition"), "1")
			case "multiple-blocks":
				write(t, filepath.Join(path, "block/sdc"), "")
			case "duplicate-lun":
				add(t, sys, dev, dataController, "2:0:0:0", "sdc")
			case "non-block":
				probe = func(string) bool { return false }
			case "class-escape":
				p := filepath.Join(sys, "class/block/sdb")
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(dev, p); err != nil {
					t.Fatal(err)
				}
			case "missing-id":
				write(t, filepath.Join(sys, "devices/vmbus", dataController, "device_id"), "unknown-controller")
			}
			links, err := scan(sys, dev, probe)
			if mode == "missing-id" {
				if err != nil || len(links) != 0 {
					t.Fatal("unknown identity selected")
				}
				return
			}
			if err == nil || strings.Contains(err.Error(), "private-value") {
				t.Fatal("unsafe disk accepted or input exposed", err)
			}
		})
	}
}
func TestForeignLinkAndDirectoryArePreserved(t *testing.T) {
	for _, mode := range []string{"foreign-link", "regular-file", "symlink-directory"} {
		t.Run(mode, func(t *testing.T) {
			_, dev := fixture(t)
			dir := filepath.Join(dev, "disk/azure/scsi1")
			target := filepath.Join(dev, "sda")
			if mode == "symlink-directory" {
				if err := os.Symlink(t.TempDir(), filepath.Join(dev, "disk")); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.MkdirAll(dir, 0755); err != nil {
					t.Fatal(err)
				}
				if mode == "foreign-link" {
					if err := os.Symlink(target, filepath.Join(dir, "lun0")); err != nil {
						t.Fatal(err)
					}
				} else {
					write(t, filepath.Join(dir, "lun0"), "preserve")
				}
			}
			if err := install(dev, []diskLink{{0, "sdb"}}); err == nil {
				t.Fatal("foreign path accepted")
			}
			if mode == "foreign-link" {
				got, err := os.Readlink(filepath.Join(dir, "lun0"))
				if err != nil || got != target {
					t.Fatal("foreign link changed")
				}
			}
		})
	}
}
func TestRealProbeRejectsFilesAndLinks(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "file"), "")
	if err := os.Symlink(filepath.Join(root, "file"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"file", "link", "missing"} {
		if isBlockDevice(filepath.Join(root, name)) {
			t.Fatal(fmt.Sprint("not a block device: ", name))
		}
	}
}

func TestHighHostLayoutIsNotGuessed(t *testing.T) {
	sys, dev := fixture(t)
	add(t, sys, dev, "f8b3781a-1e82-4818-a1c3-63d806ec15bb", "4:0:0:0", "sda")
	add(t, sys, dev, dataController, "1:0:0:0", "sdb")
	if _, err := scan(sys, dev, func(string) bool { return true }); err == nil {
		t.Fatal("unqualified vendor scan layout accepted")
	}
}

func TestApplicationMountMustUseTheApprovedDataDisk(t *testing.T) {
	for _, mode := range []string{"valid", "boot-disk", "overlay", "subdirectory", "readonly", "wrong-path", "duplicate", "extra-data-disk"} {
		t.Run(mode, func(t *testing.T) {
			sys, dev := fixture(t)
			path := add(t, sys, dev, dataController, "1:0:0:0", "sdb")
			write(t, filepath.Join(path, "block/sdb/dev"), "8:16\n")
			line := "21 1 8:16 / /work rw,relatime - ext4 /dev/sdb rw\n"
			switch mode {
			case "boot-disk":
				line = strings.Replace(line, "8:16", "8:0", 1)
			case "overlay":
				line = strings.Replace(line, "ext4", "overlay", 1)
			case "subdirectory":
				line = strings.Replace(line, " / /work ", " /foreign /work ", 1)
			case "readonly":
				line = strings.Replace(line, "rw,relatime", "ro,relatime", 1)
			case "wrong-path":
				line = strings.Replace(line, "/work", "/other", 1)
			case "duplicate":
				line += line
			case "extra-data-disk":
				add(t, sys, dev, dataController, "1:0:0:1", "sdc")
			}
			file := filepath.Join(t.TempDir(), "mountinfo")
			write(t, file, line)
			err := verifyWorkMount(sys, file)
			if (err == nil) != (mode == "valid") {
				t.Fatal("wrong mount decision", mode, err)
			}
		})
	}
}

func TestDiskFailureDiagnosticsAreFinite(t *testing.T) {
	for _, check := range []string{"EntryLimit", "HostLayout", "Address", "SysfsPath", "Controller", "Vendor", "Model", "BlockShape", "ClassPath", "Partition", "DeviceNode", "DuplicateLUN", "LinkDirectory", "LinkConflict", "LinkCreate"} {
		err := diskRejected(check)
		if !errors.Is(err, errRejected) || err.Error() != "LabAzureDiskIdentityRejected" {
			t.Fatal("diagnostic changed error contract")
		}
		if startupReason(err) != "GuestOwnershipDevice"+check+"Rejected" {
			t.Fatal("missing safe check reason")
		}
	}
	if startupReason(diskRejected("private-input")) != "GuestOwnershipStartupFailed" {
		t.Fatal("input exposed")
	}
}

func TestProbeFailureIdentifiesRejectedCheck(t *testing.T) {
	for _, tc := range []struct{ change, expected string }{
		{"host", "HostLayout"}, {"device", "DeviceNode"}, {"blocks", "BlockShape"},
		{"model", "Model"}, {"partition", "Partition"}, {"duplicate", "DuplicateLUN"},
	} {
		t.Run(tc.change, func(t *testing.T) {
			sys, dev := fixture(t)
			addr := "1:0:0:0"
			if tc.change == "host" {
				addr = "4:0:0:0"
			}
			path := add(t, sys, dev, dataController, addr, "sdb")
			probe := func(string) bool { return tc.change != "device" }
			switch tc.change {
			case "blocks":
				write(t, filepath.Join(path, "block/sdc"), "")
			case "model":
				write(t, filepath.Join(path, "model"), "private-input")
			case "partition":
				write(t, filepath.Join(path, "block/sdb/partition"), "1")
			case "duplicate":
				add(t, sys, dev, dataController, "2:0:0:0", "sdc")
			}
			_, err := scan(sys, dev, probe)
			if err == nil || startupReason(err) != "GuestOwnershipDevice"+tc.expected+"Rejected" {
				t.Fatal("wrong check reason", err)
			}
		})
	}
}

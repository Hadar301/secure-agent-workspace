// SPDX-License-Identifier: Apache-2.0
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func threeFixture() (ownershipConfig, preparedVolumePlan) {
	c, r := ownershipFixture()
	c.PVName = ""
	c.VolumeID = ""
	p := preparedVolumePlan{Version: 1, PodUID: c.PodUID, VMID: "/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/lab-rg/providers/Microsoft.Compute/virtualMachines/podvm-storage-mount-lab-01234567"}
	for i, role := range []string{"work", "gate", "audit"} {
		v := ownershipVolume{Role: role, PVName: "pvc-" + role, PVUID: fmt.Sprintf("10000000-0000-4000-8000-%012d", i), ClaimName: "public-" + role, ClaimUID: fmt.Sprintf("20000000-0000-4000-8000-%012d", i), RecordUID: fmt.Sprintf("30000000-0000-4000-8000-%012d", i), VolumeID: "/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/lab-rg/providers/Microsoft.Compute/disks/pvc-" + role, ReadOnly: role == "gate"}
		c.Volumes = append(c.Volumes, v)
		p.Volumes = append(p.Volumes, preparedVolume{Volume: v, LUN: i, StagingPath: strings.Replace(r.StagingPath, strings.Repeat("a", 64), strings.Repeat(fmt.Sprint(i+1), 64), 1), TargetPath: "/var/lib/kubelet/pods/" + c.PodUID + "/volumes/kubernetes.io~csi/" + v.PVName + "/mount"})
	}
	c.Prepared = p.Volumes
	return c, p
}
func TestThreeVolumeConfigAndExactPlan(t *testing.T) {
	c, p := threeFixture()
	raw, e := json.Marshal(c.Volumes)
	if e != nil {
		t.Fatal(e)
	}
	volumes, e := parseOwnershipVolumes(raw)
	if e != nil || len(volumes) != 3 || !c.valid() || !c.validatePrepared(p) {
		t.Fatal("valid plan rejected", e)
	}
	for _, v := range p.Volumes {
		if !c.accepts(ownershipRequest{1, c.PodUID, v.Volume.VolumeID, v.StagingPath}) {
			t.Fatal("approved request rejected")
		}
	}
	for _, change := range []string{"duplicate-role", "duplicate-disk", "foreign-group", "duplicate-pv", "duplicate-uid", "missing", "extra", "readonly-work"} {
		t.Run(change, func(t *testing.T) {
			x, _ := threeFixture()
			switch change {
			case "duplicate-role":
				x.Volumes[1].Role = "work"
			case "duplicate-disk":
				x.Volumes[1].VolumeID = x.Volumes[0].VolumeID
			case "foreign-group":
				x.Volumes[1].VolumeID = strings.Replace(x.Volumes[1].VolumeID, "lab-rg", "foreign-rg", 1)
			case "duplicate-pv":
				x.Volumes[1].PVName = x.Volumes[0].PVName
			case "duplicate-uid":
				x.Volumes[1].PVUID = x.Volumes[0].PVUID
			case "missing":
				x.Volumes = x.Volumes[:2]
			case "extra":
				x.Volumes = append(x.Volumes, x.Volumes[0])
			case "readonly-work":
				x.Volumes[0].ReadOnly = true
			}
			if x.valid() {
				t.Fatal("unsafe measured plan accepted")
			}
		})
	}
}
func TestThreeVolumeRuntimeIdentityChangesFailClosed(t *testing.T) {
	for _, change := range []string{"pod", "lun", "foreign-disk", "record", "stage", "target", "missing", "extra", "foreign-vm"} {
		t.Run(change, func(t *testing.T) {
			c, p := threeFixture()
			switch change {
			case "pod":
				p.PodUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
			case "lun":
				p.Volumes[1].LUN = p.Volumes[0].LUN
			case "foreign-disk":
				p.Volumes[1].Volume.VolumeID = "/private-input"
			case "record":
				p.Volumes[1].Volume.RecordUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
			case "stage":
				p.Volumes[1].StagingPath = "/foreign"
			case "target":
				p.Volumes[1].TargetPath = p.Volumes[0].TargetPath
			case "missing":
				p.Volumes = p.Volumes[:2]
			case "extra":
				p.Volumes = append(p.Volumes, p.Volumes[0])
			case "foreign-vm":
				p.VMID = strings.Replace(p.VMID, "lab-rg", "foreign-rg", 1)
			}
			if c.validatePrepared(p) {
				t.Fatal("changed runtime binding accepted")
			}
		})
	}
}
func TestVolumePlanJSONRejectsAmbiguityAndInput(t *testing.T) {
	c, _ := threeFixture()
	raw, _ := json.Marshal(c.Volumes)
	for _, input := range []string{string(raw) + "{}", strings.Replace(string(raw), `"readOnly":false`, `"readOnly":false,"readOnly":true`, 1), strings.Replace(string(raw), `,"readOnly":false`, "", 1), strings.Replace(string(raw), `"role":"work"`, `"role":"work","api_key":"private-input"`, 1)} {
		if _, e := parseOwnershipVolumes([]byte(input)); e == nil || strings.Contains(e.Error(), "private-input") {
			t.Fatal("ambiguous or secret-bearing input accepted")
		}
	}
}
func TestCompleteLUNSetRequiredBeforeBackend(t *testing.T) {
	_, p := threeFixture()
	for _, tc := range []struct {
		links       []diskLink
		ready, fail bool
	}{
		{nil, false, false}, {[]diskLink{{0, "sda"}, {1, "sdb"}}, false, false},
		{[]diskLink{{0, "sda"}, {1, "sdb"}, {2, "sdc"}}, true, false},
		{[]diskLink{{0, "sda"}, {1, "sdb"}, {4, "sdc"}}, false, true},
		{[]diskLink{{0, "sda"}, {1, "sdb"}, {2, "sdc"}, {3, "sdd"}}, false, true},
	} {
		ready, e := matchVolumeDevices(tc.links, p.Volumes)
		if ready != tc.ready || (e != nil) != tc.fail {
			t.Fatal("wrong device set decision")
		}
	}
}
func TestThreeMountsKeepExactDeviceAndReadOnlyChecks(t *testing.T) {
	for _, change := range []string{"valid", "wrong-device", "wrong-mode", "foreign-lun", "subdir", "duplicate-mount"} {
		t.Run(change, func(t *testing.T) {
			sys, dev := fixture(t)
			lines := ""
			for i, role := range []string{"work", "gate", "audit"} {
				name := fmt.Sprintf("sd%c", 'b'+i)
				path := add(t, sys, dev, dataController, fmt.Sprintf("1:0:0:%d", i), name)
				device := fmt.Sprintf("8:%d", 16*(i+1))
				write(t, filepath.Join(path, "block", name, "dev"), device+"\n")
				mode := "rw"
				if role == "gate" {
					mode = "ro"
				}
				lines += fmt.Sprintf("%d 1 %s / /%s %s,relatime - ext4 /dev/%s %s\n", 21+i, device, role, mode, name, mode)
			}
			expected := []int{0, 1, 2}
			switch change {
			case "wrong-device":
				lines = strings.Replace(lines, "8:32", "8:0", 1)
			case "wrong-mode":
				lines = strings.Replace(lines, "/gate ro,", "/gate rw,", 1)
			case "foreign-lun":
				expected = []int{0, 1, 4}
			case "subdir":
				lines = strings.Replace(lines, " / /gate ", " /foreign /gate ", 1)
			case "duplicate-mount":
				lines += strings.Split(lines, "\n")[1] + "\n"
			}
			file := filepath.Join(t.TempDir(), "mountinfo")
			write(t, file, lines)
			_, e := verifyDiskMountAt(sys, file, "/gate", expected, 1, true)
			if (e == nil) != (change == "valid") {
				t.Fatal("wrong mount result", e)
			}
		})
	}
}
func TestPlanReaderHasBoundedMissingFileFailure(t *testing.T) {
	c, _ := threeFixture()
	_, e := waitPreparedVolumes(c, filepath.Join(t.TempDir(), "absent"), 0)
	if e == nil || e.Error() != "GuestVolumePlanTimeout" {
		t.Fatal("missing plan did not stop")
	}
	_ = os.Getuid() // UID-dependent file-mode tests run in the native Linux build.
}

func TestPrivatePlanFileRules(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("positive root-owned plan fixture runs in native Linux build")
	}
	for _, change := range []string{"valid", "mode", "symlink", "extra", "duplicate", "null-lun", "missing-mode", "foreign-record"} {
		t.Run(change, func(t *testing.T) {
			c, p := threeFixture()
			raw, _ := json.Marshal(p)
			path := filepath.Join(t.TempDir(), "volume-plan.json")
			switch change {
			case "extra":
				raw = []byte(strings.TrimSuffix(string(raw), "}") + `,"api_key":"private-input"}`)
			case "duplicate":
				raw = []byte(strings.Replace(string(raw), `"version":1`, `"version":1,"version":2`, 1))
			case "null-lun":
				raw = []byte(strings.Replace(string(raw), `"lun":0`, `"lun":null`, 1))
			case "missing-mode":
				raw = []byte(strings.Replace(string(raw), `,"readOnly":false`, "", 1))
			case "foreign-record":
				p.Volumes[0].Volume.RecordUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
				raw, _ = json.Marshal(p)
			}
			if e := os.WriteFile(path, raw, 0600); e != nil {
				t.Fatal(e)
			}
			if change == "mode" {
				if e := os.Chmod(path, 0644); e != nil {
					t.Fatal(e)
				}
			}
			if change == "symlink" {
				target := path + "-target"
				if e := os.Rename(path, target); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(target, path); e != nil {
					t.Fatal(e)
				}
			}
			volumes, e := waitPreparedVolumes(c, path, 1000000000)
			if (e == nil) != (change == "valid") || (e == nil && len(volumes) != 3) {
				t.Fatal("wrong private file decision", e)
			}
			if e != nil && strings.Contains(e.Error(), "private-input") {
				t.Fatal("input exposed")
			}
		})
	}
}
func TestOwnershipDoesNotTrustAChangedPreparedPlan(t *testing.T) {
	c, p := threeFixture()
	r := ownershipRequest{1, c.PodUID, p.Volumes[0].Volume.VolumeID, p.Volumes[0].StagingPath}
	c.Prepared[0].Volume.RecordUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	if c.accepts(r) {
		t.Fatal("changed runtime plan accepted")
	}
}

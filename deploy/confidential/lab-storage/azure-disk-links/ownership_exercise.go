// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

type publicVolumeIO interface {
	Read(string, string) (string, error)
	Create(string, string, string) error
	Append(string, string, string) error
}
type guestPublicVolumeIO struct{}

var publicMarkers = []struct{ role, name, value string }{
	{"work", "saw-storage-check", "saw-storage-lab"},
	{"gate", "saw-gate-check", "saw-gate-lab"},
	{"audit", "saw-audit-check", "saw-audit-seed\n"},
}

func publicFile(role, name string, flags int) (*os.File, error) {
	allowed := false
	for _, m := range publicMarkers {
		if role == m.role && name == m.name {
			allowed = true
		}
	}
	if role == "gate" && name == "saw-gate-write-must-fail" {
		allowed = true
	}
	if role == "work" && name == "saw-work-write-check" {
		allowed = true
	}
	if !allowed {
		return nil, ownershipRejected
	}
	f, e := os.OpenFile("/"+role+"/"+name, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return nil, e
	}
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > 128 {
		f.Close()
		return nil, ownershipRejected
	}
	return f, nil
}
func (guestPublicVolumeIO) Read(role, name string) (string, error) {
	f, e := publicFile(role, name, os.O_RDONLY)
	if e != nil {
		return "", e
	}
	raw, e := io.ReadAll(io.LimitReader(f, 129))
	closeErr := f.Close()
	if e != nil || closeErr != nil || len(raw) > 128 {
		return "", ownershipRejected
	}
	return string(raw), nil
}
func (guestPublicVolumeIO) Create(role, name, value string) error {
	f, e := publicFile(role, name, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if e != nil {
		return e
	}
	_, e = f.WriteString(value)
	closeErr := f.Close()
	if e != nil {
		return e
	}
	return closeErr
}
func (guestPublicVolumeIO) Append(role, name, value string) error {
	f, e := publicFile(role, name, os.O_WRONLY|os.O_APPEND)
	if e != nil {
		return e
	}
	_, e = f.WriteString(value)
	closeErr := f.Close()
	if e != nil {
		return e
	}
	return closeErr
}
func exercisePublicVolumes(mode string, fs publicVolumeIO) error {
	reject := func() error { return errors.New("LabThreeVolumeCheckFailed") }
	if mode != "seed" && mode != "verify" {
		return reject()
	}
	for _, m := range publicMarkers {
		actual, e := fs.Read(m.role, m.name)
		if mode == "seed" && errors.Is(e, os.ErrNotExist) {
			if fs.Create(m.role, m.name, m.value) != nil {
				return reject()
			}
			actual, e = fs.Read(m.role, m.name)
		}
		if e != nil || actual != m.value {
			return reject()
		}
	}
	if mode == "verify" {
		// EACCES does not prove a read-only mount. Require the kernel's EROFS.
		if e := fs.Create("gate", "saw-gate-write-must-fail", "denied"); !errors.Is(e, syscall.EROFS) {
			return errors.New("LabGateReadOnlyUnverified")
		}
		if fs.Create("work", "saw-work-write-check", "saw-work-writable") != nil {
			return reject()
		}
		if fs.Append("audit", "saw-audit-check", "saw-audit-verify\n") != nil {
			return reject()
		}
		value, e := fs.Read("audit", "saw-audit-check")
		if e != nil || value != "saw-audit-seed\nsaw-audit-verify\n" {
			return reject()
		}
	}
	return nil
}
func verifyThreeMounted(sys, mountInfo, mode string) error {
	reject := func() error { return errors.New("LabThreeVolumeMountRejected") }
	if mode != "seed" && mode != "verify" {
		return reject()
	}
	links, e := scan(sys, "/dev", func(string) bool { return true })
	if e != nil || len(links) != 3 {
		return reject()
	}
	raw, e := os.ReadFile(mountInfo)
	if e != nil || len(raw) > 1024*1024 {
		return reject()
	}
	expected := []int{}
	devices := map[string]int{}
	for _, link := range links {
		d, e := os.ReadFile(filepath.Join(sys, "class/block", link.name, "dev"))
		if e != nil {
			return reject()
		}
		device := strings.TrimSpace(string(d))
		if _, exists := devices[device]; exists {
			return reject()
		}
		devices[device] = link.lun
		expected = append(expected, link.lun)
	}
	seen := map[int]bool{}
	for _, role := range []string{"work", "gate", "audit"} {
		found := false
		lun := 0
		for _, line := range strings.Split(string(raw), "\n") {
			halves := strings.SplitN(line, " - ", 2)
			if len(halves) != 2 {
				continue
			}
			fields := strings.Fields(halves[0])
			if len(fields) < 6 || fields[4] != "/"+role {
				continue
			}
			var ok bool
			lun, ok = devices[fields[2]]
			if found || !ok || seen[lun] {
				return reject()
			}
			found = true
		}
		if !found {
			return reject()
		}
		seen[lun] = true
		if _, e = verifyDiskMountAt(sys, mountInfo, "/"+role, expected, lun, role == "gate" && mode == "verify"); e != nil {
			return reject()
		}
	}
	return nil
}
func exerciseGuestVolumes(mode string) error {
	if os.Geteuid() != 65534 {
		return errors.New("LabThreeVolumeUserRejected")
	}
	if e := verifyThreeMounted("/sys", "/proc/self/mountinfo", mode); e != nil {
		return e
	}
	if e := exercisePublicVolumes(mode, guestPublicVolumeIO{}); e != nil {
		return e
	}
	return verifyThreeMounted("/sys", "/proc/self/mountinfo", mode)
}

func exerciseReason(mode string, failure error) string {
	if failure == nil && mode == "seed" {
		return "LabThreeVolumeSeedPassed"
	}
	if failure == nil && mode == "verify" {
		return "LabThreeVolumeVerifyPassed"
	}
	if failure != nil {
		switch failure.Error() {
		case "LabGateReadOnlyUnverified", "LabThreeVolumeMountRejected", "LabThreeVolumeUserRejected", "LabThreeVolumeCheckFailed":
			return failure.Error()
		}
	}
	return "LabThreeVolumeCheckFailed"
}

// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// Public, measured inputs. No credential or cloud authentication field exists.
type ownershipVolume struct {
	Role      string `json:"role"`
	PVName    string `json:"pvName"`
	PVUID     string `json:"pvUID"`
	ClaimName string `json:"claimName"`
	ClaimUID  string `json:"claimUID"`
	RecordUID string `json:"recordUID"`
	VolumeID  string `json:"volumeID"`
	ReadOnly  bool   `json:"readOnly"`
}
type preparedVolume struct {
	Volume      ownershipVolume `json:"volume"`
	LUN         int             `json:"lun"`
	StagingPath string          `json:"stagingPath"`
	TargetPath  string          `json:"targetPath"`
}
type preparedVolumePlan struct {
	Version int              `json:"version"`
	PodUID  string           `json:"podUID"`
	VMID    string           `json:"vmID"`
	Volumes []preparedVolume `json:"volumes"`
}

// Reject duplicate JSON keys at every level before decoding the closed types.
func exactJSON(raw []byte, value any, limit int) error {
	if len(raw) == 0 || len(raw) > limit {
		return ownershipRejected
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	var item func(int) error
	item = func(depth int) error {
		if depth > 8 {
			return ownershipRejected
		}
		token, e := d.Token()
		if e != nil {
			return ownershipRejected
		}
		if delim, ok := token.(json.Delim); ok {
			switch delim {
			case '{':
				seen := map[string]bool{}
				for d.More() {
					k, e := d.Token()
					key, ok := k.(string)
					if e != nil || !ok || seen[key] {
						return ownershipRejected
					}
					seen[key] = true
					if e = item(depth + 1); e != nil {
						return e
					}
				}
				end, e := d.Token()
				if e != nil || end != json.Delim('}') {
					return ownershipRejected
				}
			case '[':
				count := 0
				for d.More() {
					count++
					if count > 16 {
						return ownershipRejected
					}
					if e := item(depth + 1); e != nil {
						return e
					}
				}
				end, e := d.Token()
				if e != nil || end != json.Delim(']') {
					return ownershipRejected
				}
			default:
				return ownershipRejected
			}
		}
		return nil
	}
	if item(0) != nil {
		return ownershipRejected
	}
	if _, e := d.Token(); e != io.EOF {
		return ownershipRejected
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(value) != nil || d.Decode(new(any)) != io.EOF {
		return ownershipRejected
	}
	return nil
}
func requiredKeys(raw []byte, keys ...string) bool {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || len(m) != len(keys) {
		return false
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	return true
}
func volumeJSONKeys(raw []byte) bool {
	if !requiredKeys(raw, "role", "pvName", "pvUID", "claimName", "claimUID", "recordUID", "volumeID", "readOnly") {
		return false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return false
	}
	boolean := strings.TrimSpace(string(fields["readOnly"]))
	return boolean == "true" || boolean == "false"
}
func parseOwnershipVolumes(raw []byte) ([]ownershipVolume, error) {
	var volumes []ownershipVolume
	if exactJSON(raw, &volumes, 8192) != nil || len(volumes) != 3 {
		return nil, ownershipRejected
	}
	var rows []json.RawMessage
	if json.Unmarshal(raw, &rows) != nil {
		return nil, ownershipRejected
	}
	for _, row := range rows {
		if !volumeJSONKeys(row) {
			return nil, ownershipRejected
		}
	}
	return volumes, nil
}

func (c ownershipConfig) validThree() bool {
	if c.PVName != "" || c.VolumeID != "" || len(c.Volumes) != 3 {
		return false
	}
	pvNames := map[string]bool{}
	names := map[string]bool{}
	identities := map[string]bool{}
	disks := map[string]bool{}
	for i, v := range c.Volumes {
		if v.Role != []string{"work", "gate", "audit"}[i] || (v.Role != "gate" && v.ReadOnly) ||
			!labelPattern.MatchString(v.ClaimName) || strings.Contains(v.ClaimName, "..") {
			return false
		}
		single := ownershipConfig{Registration: c.Registration, PodUID: c.PodUID, PVName: v.PVName, VolumeID: v.VolumeID, Driver: c.Driver}
		if !single.valid() || names[v.ClaimName] || pvNames[v.PVName] || disks[v.VolumeID] || strings.TrimSuffix(v.VolumeID, "/disks/"+v.PVName) != strings.TrimSuffix(c.Volumes[0].VolumeID, "/disks/"+c.Volumes[0].PVName) {
			return false
		}
		names[v.ClaimName] = true
		pvNames[v.PVName] = true
		disks[v.VolumeID] = true
		for _, uid := range []string{v.PVUID, v.ClaimUID, v.RecordUID} {
			if !uuidPattern.MatchString(uid) || identities[uid] {
				return false
			}
			identities[uid] = true
		}
	}
	return true
}
func (c ownershipConfig) validatePrepared(p preparedVolumePlan) bool {
	if !c.validThree() || p.Version != 1 || p.PodUID != c.PodUID || len(p.Volumes) != 3 {
		return false
	}
	group := strings.TrimSuffix(c.Volumes[0].VolumeID, "/disks/"+c.Volumes[0].PVName)
	if !strings.HasPrefix(p.VMID, group+"/virtualMachines/") || !regexp.MustCompile(`^podvm-storage-mount-lab-[a-f0-9]{8}$`).MatchString(strings.TrimPrefix(p.VMID, group+"/virtualMachines/")) {
		return false
	}
	return c.validPreparedVolumes(p.Volumes)
}
func (c ownershipConfig) validPreparedVolumes(volumes []preparedVolume) bool {
	if !c.validThree() || len(volumes) != 3 {
		return false
	}
	luns := map[int]bool{}
	paths := map[string]bool{}
	for i, v := range volumes {
		if v.Volume != c.Volumes[i] || v.LUN < 0 || v.LUN > 63 || luns[v.LUN] || paths[v.StagingPath] {
			return false
		}
		prefix := "/var/lib/kubelet/plugins/kubernetes.io/csi/" + c.Driver + "/"
		if !strings.HasPrefix(v.StagingPath, prefix) || !regexp.MustCompile(`^[a-f0-9]{64}/globalmount$`).MatchString(strings.TrimPrefix(v.StagingPath, prefix)) ||
			v.TargetPath != "/var/lib/kubelet/pods/"+c.PodUID+"/volumes/kubernetes.io~csi/"+v.Volume.PVName+"/mount" {
			return false
		}
		luns[v.LUN] = true
		paths[v.StagingPath] = true
	}
	return true
}
func (c ownershipConfig) acceptsThree(r ownershipRequest) bool {
	if !c.validPreparedVolumes(c.Prepared) || r.Version != 1 || r.PodUID != c.PodUID {
		return false
	}
	for _, v := range c.Prepared {
		if v.Volume.VolumeID == r.VolumeID && v.StagingPath == r.StagingPath {
			return true
		}
	}
	return false
}
func (c ownershipConfig) preparedFor(volumeID string) (preparedVolume, bool) {
	for _, v := range c.Prepared {
		if v.Volume.VolumeID == volumeID {
			return v, true
		}
	}
	return preparedVolume{}, false
}
func waitPreparedVolumes(c ownershipConfig, path string, timeout time.Duration) ([]preparedVolume, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if errors.Is(e, os.ErrNotExist) {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if e != nil {
			return nil, errors.New("GuestVolumePlanRejected")
		}
		info, e := f.Stat()
		if e != nil {
			f.Close()
			return nil, errors.New("GuestVolumePlanRejected")
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		// The writer publishes complete bytes with a no-replace hard link, then
		// removes its private temporary name. Accept only the final single link.
		if ok && info.Mode().IsRegular() && info.Mode().Perm() == 0600 && st.Uid == 0 && st.Nlink == 2 {
			f.Close()
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || st.Uid != 0 || st.Nlink != 1 || info.Size() > 16384 {
			f.Close()
			return nil, errors.New("GuestVolumePlanRejected")
		}
		raw, e := io.ReadAll(io.LimitReader(f, 16385))
		closeErr := f.Close()
		var p preparedVolumePlan
		if e != nil || closeErr != nil || exactJSON(raw, &p, 16384) != nil || !requiredKeys(raw, "version", "podUID", "vmID", "volumes") || !c.validatePrepared(p) {
			return nil, errors.New("GuestVolumePlanRejected")
		}
		var fields struct {
			Volumes []json.RawMessage `json:"volumes"`
		}
		if json.Unmarshal(raw, &fields) != nil {
			return nil, errors.New("GuestVolumePlanRejected")
		}
		for _, row := range fields.Volumes {
			var entry map[string]json.RawMessage
			if !requiredKeys(row, "volume", "lun", "stagingPath", "targetPath") || json.Unmarshal(row, &entry) != nil ||
				!regexp.MustCompile(`^[0-9]{1,2}$`).Match(bytes.TrimSpace(entry["lun"])) {
				return nil, errors.New("GuestVolumePlanRejected")
			}
			if !volumeJSONKeys(entry["volume"]) {
				return nil, errors.New("GuestVolumePlanRejected")
			}
		}
		return p.Volumes, nil
	}
	return nil, errors.New("GuestVolumePlanTimeout")
}
func matchVolumeDevices(links []diskLink, volumes []preparedVolume) (bool, error) {
	if len(links) > len(volumes) {
		return false, errors.New("GuestVolumeDeviceSetRejected")
	}
	allowed := map[int]bool{}
	for _, v := range volumes {
		allowed[v.LUN] = true
	}
	seen := map[int]bool{}
	for _, link := range links {
		if !allowed[link.lun] || seen[link.lun] {
			return false, errors.New("GuestVolumeDeviceSetRejected")
		}
		seen[link.lun] = true
	}
	return len(links) == len(volumes), nil
}
func prepareVolumeDevices(c ownershipConfig) error {
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		links, e := scan("/sys", "/dev", isBlockDevice)
		if e != nil {
			return e
		}
		ready, e := matchVolumeDevices(links, c.Prepared)
		if e != nil {
			return e
		}
		if ready {
			return install("/dev", links)
		}
		time.Sleep(time.Second)
	}
	return errors.New("GuestVolumeDeviceTimeout")
}

// SPDX-License-Identifier: Apache-2.0
package main

import (
	"errors"
	"os"
	"syscall"
	"testing"
)

type fakePublicVolumeIO struct {
	values    map[string]string
	calls     []string
	gateError error
}

func (f *fakePublicVolumeIO) Read(role, name string) (string, error) {
	f.calls = append(f.calls, "read:"+role)
	v, ok := f.values[role+"/"+name]
	if !ok {
		return "", os.ErrNotExist
	}
	return v, nil
}
func (f *fakePublicVolumeIO) Create(role, name, value string) error {
	f.calls = append(f.calls, "create:"+role)
	if role == "gate" && name == "saw-gate-write-must-fail" {
		return f.gateError
	}
	key := role + "/" + name
	if _, ok := f.values[key]; ok {
		return os.ErrExist
	}
	f.values[key] = value
	return nil
}
func (f *fakePublicVolumeIO) Append(role, name, value string) error {
	f.calls = append(f.calls, "append:"+role)
	key := role + "/" + name
	if _, ok := f.values[key]; !ok {
		return os.ErrNotExist
	}
	f.values[key] += value
	return nil
}
func seededPublicVolumes(t *testing.T) *fakePublicVolumeIO {
	t.Helper()
	f := &fakePublicVolumeIO{values: map[string]string{}, gateError: syscall.EROFS}
	if e := exercisePublicVolumes("seed", f); e != nil {
		t.Fatal(e)
	}
	f.calls = nil
	return f
}
func TestFreshVolumeVerificationReadsBeforeWrites(t *testing.T) {
	f := seededPublicVolumes(t)
	if e := exercisePublicVolumes("verify", f); e != nil {
		t.Fatal(e)
	}
	for i, role := range []string{"work", "gate", "audit"} {
		if f.calls[i] != "read:"+role {
			t.Fatal("write occurred before persistence reads")
		}
	}
}
func TestMissingPersistedMarkerIsNeverRecreated(t *testing.T) {
	for _, role := range []string{"work", "gate", "audit"} {
		f := seededPublicVolumes(t)
		for _, m := range publicMarkers {
			if m.role == role {
				delete(f.values, role+"/"+m.name)
			}
		}
		if exercisePublicVolumes("verify", f) == nil {
			t.Fatal("missing marker accepted")
		}
		for _, call := range f.calls {
			if len(call) > 5 && call[:5] != "read:" {
				t.Fatal("missing marker caused mutation")
			}
		}
	}
}
func TestGateRequiresEROFSInsteadOfPermissions(t *testing.T) {
	for _, e := range []error{syscall.EACCES, syscall.EPERM, nil, errors.New("private-input")} {
		f := seededPublicVolumes(t)
		f.gateError = e
		result := exercisePublicVolumes("verify", f)
		if result == nil || result.Error() != "LabGateReadOnlyUnverified" {
			t.Fatal("read-only gate was not proved")
		}
		if _, ok := f.values["work/saw-work-write-check"]; ok {
			t.Fatal("continued after gate failure")
		}
	}
}
func TestUnknownPublicMarkerIsPreserved(t *testing.T) {
	f := seededPublicVolumes(t)
	f.values["gate/saw-gate-check"] = "unknown"
	if exercisePublicVolumes("seed", f) == nil || f.values["gate/saw-gate-check"] != "unknown" {
		t.Fatal("unknown marker changed")
	}
}

func TestExerciseReasonNeverExposesInput(t *testing.T) {
	if exerciseReason("verify", errors.New("private-input")) != "LabThreeVolumeCheckFailed" {
		t.Fatal("input exposed")
	}
	if exerciseReason("seed", nil) != "LabThreeVolumeSeedPassed" || exerciseReason("verify", nil) != "LabThreeVolumeVerifyPassed" {
		t.Fatal("success mode changed")
	}
}

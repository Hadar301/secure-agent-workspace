// SPDX-License-Identifier: Apache-2.0
package wrapper

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	api "github.com/confidential-containers/cloud-api-adaptor/src/csi-wrapper/pkg/apis/peerpodvolume/v1alpha1"
	peerclient "github.com/confidential-containers/cloud-api-adaptor/src/csi-wrapper/pkg/generated/peerpodvolume/clientset/versioned"
	"github.com/container-storage-interface/spec/lib/go/csi"
	"github.com/golang/protobuf/jsonpb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"io"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLabTargetScope(t *testing.T) {
	service := &NodeService{}
	uid := "01234567-89ab-4cde-8f01-23456789abcd"
	for _, root := range []string{"/var/lib/kubelet", "/var/data/kubelet"} {
		pod, volume, err := service.getPodUIDandVolumeName(root + "/pods/" + uid + "/volumes/kubernetes.io~csi/pvc-test/mount")
		if err != nil || pod != uid || volume != "pvc-test" {
			t.Fatal("valid lab target rejected")
		}
	}
	for _, path := range []string{"", "/var/lib/kubelet", "/tmp/pods/" + uid + "/volumes/kubernetes.io~csi/pvc-test/mount", "/var/lib/kubelet/pods/" + uid + "/volumes/kubernetes.io~csi/../mount", "/var/lib/kubelet/pods/not-a-uid/volumes/kubernetes.io~csi/pvc-test/mount", "/var/lib/kubelet/pods/" + uid + "/volumes/kubernetes.io~csi/pvc-test/mount/extra"} {
		_, _, err := service.getPodUIDandVolumeName(path)
		if status.Code(err) != codes.InvalidArgument || status.Convert(err).Message() != "LabVolumeTargetRejected" {
			t.Fatal("unsafe target accepted or input exposed")
		}
	}
}

type labIdentity struct {
	csi.UnimplementedIdentityServer
	name string
}

func (i *labIdentity) GetPluginInfo(context.Context, *csi.GetPluginInfoRequest) (*csi.GetPluginInfoResponse, error) {
	return &csi.GetPluginInfoResponse{Name: i.name, VendorVersion: "lab-test"}, nil
}
func TestLabIdentityUsesItsOwnSocket(t *testing.T) {
	for _, name := range []string{"saw-ppvc-0123456789abcdef.disk.csi.saw.redhat.com", "saw-ppvc-fedcba9876543210.disk.csi.saw.redhat.com"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "driver.sock")
			listener, err := net.Listen("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			server := grpc.NewServer()
			csi.RegisterIdentityServer(server, &labIdentity{name: name})
			go server.Serve(listener)
			defer server.Stop()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			reply, err := NewIdentityService(path).GetPluginInfo(ctx, &csi.GetPluginInfoRequest{})
			if err != nil || reply.GetName() != name {
				t.Fatal("wrapper changed the isolated driver identity")
			}
		})
	}
}

func TestLabStagingScope(t *testing.T) {
	service := &NodeService{Namespace: "saw-ppvc-0123456789abcdef"}
	valid := "/var/lib/kubelet/plugins/kubernetes.io/csi/saw-ppvc-0123456789abcdef.disk.csi.saw.redhat.com/abcdef/globalmount"
	if err := service.validateStagingTarget(valid); err != nil {
		t.Fatal("valid staging path rejected")
	}
	for _, path := range []string{"/var/lib/kubelet", strings.Replace(valid, "0123456789abcdef", "fedcba9876543210", 1), strings.Replace(valid, "abcdef/globalmount", "../globalmount", 1)} {
		if status.Code(service.validateStagingTarget(path)) != codes.InvalidArgument {
			t.Fatal("foreign staging path accepted")
		}
	}
}

func TestLabCleanupUsesUpdatedVersion(t *testing.T) {
	uid := "01234567-89ab-4cde-8f01-23456789abcd"
	target := "/var/lib/kubelet/pods/" + uid + "/volumes/kubernetes.io~csi/pvc-test/mount"
	record := api.PeerpodVolume{TypeMeta: metav1.TypeMeta{APIVersion: "confidentialcontainers.org/v1alpha1", Kind: "PeerpodVolume"}, ObjectMeta: metav1.ObjectMeta{Name: "volume-test", Namespace: "lab", ResourceVersion: "1"}}
	record.Spec.PodUID = uid
	record.Spec.VolumeName = "pvc-test"
	record.Spec.TargetPath = target
	updates := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			json.NewEncoder(w).Encode(record)
			return
		}
		if r.Method != http.MethodPut {
			t.Errorf("unexpected API mutation: %s", r.Method)
			w.WriteHeader(500)
			return
		}
		var received api.PeerpodVolume
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Error(err)
			w.WriteHeader(500)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/status") {
			if received.ResourceVersion != "2" || received.Status.State != api.NodeUnpublishVolumeCached {
				t.Error("cleanup used stale state or resource version")
				w.WriteHeader(409)
				return
			}
			received.ResourceVersion = "3"
		} else {
			if received.Spec.WrapperNodeUnpublishVolumeReq == "" {
				t.Error("cleanup request missing")
			}
			received.ResourceVersion = "2"
		}
		updates++
		json.NewEncoder(w).Encode(received)
	}))
	defer server.Close()
	client, err := peerclient.NewForConfig(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	service := &NodeService{Namespace: "lab", PeerpodvolumeClient: client}
	_, err = service.NodeUnpublishVolume(context.Background(), &csi.NodeUnpublishVolumeRequest{VolumeId: "volume-test", TargetPath: "/var/lib/kubelet"})
	if status.Code(err) != codes.InvalidArgument || updates != 0 {
		t.Fatal("unsafe cleanup reached a mutation")
	}
	_, err = service.NodeUnpublishVolume(context.Background(), &csi.NodeUnpublishVolumeRequest{VolumeId: "volume-test", TargetPath: target})
	if err != nil || updates != 2 {
		t.Fatalf("idempotent scoped cleanup failed: %v", err)
	}
}

func TestLabProvisioningScopeAndCredentialExclusion(t *testing.T) {
	namespace := "saw-ppvc-0123456789abcdef"
	parameters := map[string]string{"peerpod": "true", "csi.storage.k8s.io/pvc/namespace": "saw-ppvc-probe-0123456789abcdef"}
	if err := labCreateScope(namespace, &csi.CreateVolumeRequest{Parameters: parameters}); err != nil {
		t.Fatal("valid lab claim rejected")
	}
	foreign := map[string]string{"peerpod": "true", "csi.storage.k8s.io/pvc/namespace": "other-owner"}
	service := &ControllerService{Namespace: namespace}
	_, err := service.CreateVolume(context.Background(), &csi.CreateVolumeRequest{Parameters: foreign})
	if status.Code(err) != codes.PermissionDenied || status.Convert(err).Message() != "LabClaimScopeRejected" {
		t.Fatal("foreign claim reached the backend")
	}
	if status.Code(labCreateScope("default", &csi.CreateVolumeRequest{Parameters: parameters})) != codes.PermissionDenied {
		t.Fatal("unscoped installation accepted")
	}
	secret := map[string]string{"api_key": "do-not-expose"}
	_, err = service.CreateVolume(context.Background(), &csi.CreateVolumeRequest{Parameters: parameters, Secrets: secret})
	if status.Code(err) != codes.InvalidArgument || strings.Contains(err.Error(), "do-not-expose") {
		t.Fatal("credential payload accepted or exposed")
	}
	node := &NodeService{}
	_, err = node.NodeStageVolume(context.Background(), &csi.NodeStageVolumeRequest{Secrets: secret})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatal("node stage reached storage with a credential")
	}
	_, err = node.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{Secrets: secret})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatal("node publish reached storage with a credential")
	}
}

type labStageBackend struct {
	csi.UnimplementedNodeServer
	failure  error
	block    bool
	failFor  int
	attempts int
	mu       sync.Mutex
	started  chan struct{}
}

func (b *labStageBackend) NodeStageVolume(ctx context.Context, request *csi.NodeStageVolumeRequest) (*csi.NodeStageVolumeResponse, error) {
	if err := b.operate(ctx, request.PublishContext); err != nil {
		return nil, err
	}
	return &csi.NodeStageVolumeResponse{}, nil
}
func (b *labStageBackend) NodePublishVolume(ctx context.Context, request *csi.NodePublishVolumeRequest) (*csi.NodePublishVolumeResponse, error) {
	if err := b.operate(ctx, request.PublishContext); err != nil {
		return nil, err
	}
	return &csi.NodePublishVolumeResponse{}, nil
}
func (b *labStageBackend) operate(ctx context.Context, publishContext map[string]string) error {
	if publishContext["LUN"] != "0" {
		return status.Error(codes.InvalidArgument, "bad test LUN")
	}
	b.mu.Lock()
	b.attempts++
	attempt := b.attempts
	failure := b.failure
	if b.failFor > 0 && attempt > b.failFor {
		failure = nil
	}
	b.mu.Unlock()
	if b.started != nil {
		select {
		case b.started <- struct{}{}:
		default:
		}
	}
	if b.block {
		<-ctx.Done()
		return ctx.Err()
	}
	return failure
}
func TestLabGuestVolumeStatusIsBoundedAndSafe(t *testing.T) {
	cases := []struct {
		name, reason                                         string
		failure                                              error
		block, missingBackend, foreign, concurrent           bool
		malformed, credentials, changedStaging, changedState bool
		ownership                                            bool
		failFor                                              int
	}{
		{name: "success"},
		{name: "ownership-missing", ownership: true, reason: "GuestOwnershipUnavailable"},
		{name: "delayed-device", failFor: 2, failure: status.Error(codes.Internal, "failed to find disk: do-not-expose")},
		{name: "concurrent-stage", reason: "GuestStageTimeout", block: true, concurrent: true},
		{name: "device", reason: "GuestDeviceUnavailable", failure: status.Error(codes.Internal, "failed to find disk: do-not-expose")},
		{name: "mount", reason: "GuestMountFailed", failure: status.Error(codes.Internal, "could not mount do-not-expose")},
		{name: "permission", reason: "GuestStagePermissionDenied", failure: status.Error(codes.PermissionDenied, "do-not-expose")},
		{name: "generic", reason: "GuestStageFailed", failure: status.Error(codes.Internal, "do-not-expose")},
		{name: "timeout", reason: "GuestStageTimeout", block: true},
		{name: "missing-backend", reason: "GuestBackendUnavailable", missingBackend: true},
		{name: "foreign-replacement", foreign: true},
		{name: "changed-staging-path", changedStaging: true},
		{name: "changed-state", changedState: true},
		{name: "malformed-request", malformed: true, reason: "GuestStageRequestRejected"},
		{name: "credential-request", credentials: true, reason: "GuestStageRequestRejected"},
	}
	for _, stage := range []bool{true, false} {
		for _, tc := range cases {
			if !stage && tc.ownership {
				continue
			}
			operation := "stage"
			if !stage {
				operation = "publish"
			}
			t.Run(operation+"/"+tc.name, func(t *testing.T) {
				original := api.PeerpodVolume{ObjectMeta: metav1.ObjectMeta{Name: "lab-volume", Namespace: "lab", ResourceVersion: "1"}}
				original.Spec.PodUID = "01234567-89ab-4cde-8f01-23456789abcd"
				original.Spec.VolumeID = "lab-volume"
				original.Spec.VMID = "lab-vm"
				original.Spec.TargetPath = "/var/lib/kubelet/pods/" + original.Spec.PodUID + "/volumes/kubernetes.io~csi/lab-volume/mount"
				original.Status.State = api.ControllerPublishVolumeApplied
				if !stage {
					original.Status.State = api.NodeStageVolumeApplied
				}
				var encoded bytes.Buffer
				if err := (&jsonpb.Marshaler{}).Marshal(&encoded, &csi.NodeStageVolumeRequest{VolumeId: "lab-volume"}); err != nil {
					t.Fatal(err)
				}
				original.Spec.WrapperNodeStageVolumeReq = encoded.String()
				original.Spec.WrapperNodePublishVolumeReq = encoded.String()
				original.Spec.StagingTargetPath = "/var/lib/kubelet/plugins/test/globalmount"
				if tc.malformed {
					original.Spec.WrapperNodeStageVolumeReq = "not-json"
					original.Spec.WrapperNodePublishVolumeReq = "not-json"
				}
				if tc.credentials {
					secretRequest := `{"volumeId":"lab-volume","secrets":{"test":"do-not-expose"}}`
					original.Spec.WrapperNodeStageVolumeReq = secretRequest
					original.Spec.WrapperNodePublishVolumeReq = secretRequest
				}
				original.Spec.WrapperControllerPublishVolumeRes = `{"publishContext":{"LUN":"0"}}`
				reports := make(chan api.PeerpodVolume, 1)
				apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					latest := original.DeepCopy()
					latest.ResourceVersion = "17"
					if tc.changedStaging {
						latest.Spec.StagingTargetPath = "/foreign/globalmount"
					}
					if tc.changedState {
						latest.Status.State = api.NodeUnpublishVolumeCached
					}
					if tc.foreign {
						latest.Spec.PodUID = "ffffffff-ffff-4fff-8fff-ffffffffffff"
					}
					if r.Method == http.MethodGet {
						json.NewEncoder(w).Encode(latest)
						return
					}
					if r.Method != http.MethodPut || !strings.HasSuffix(r.URL.Path, "/status") {
						t.Error("unexpected status mutation")
						w.WriteHeader(500)
						return
					}
					var report api.PeerpodVolume
					if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
						t.Error(err)
						w.WriteHeader(500)
						return
					}
					if report.ResourceVersion != "17" {
						t.Error("status used a stale version")
					}
					reports <- report
					json.NewEncoder(w).Encode(report)
				}))
				defer apiServer.Close()
				client, err := peerclient.NewForConfig(&rest.Config{Host: apiServer.URL})
				if err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(t.TempDir(), "backend.sock")
				backend := &labStageBackend{failure: tc.failure, block: tc.block, failFor: tc.failFor, started: make(chan struct{}, 1)}
				if !tc.missingBackend {
					listener, err := net.Listen("unix", path)
					if err != nil {
						t.Fatal(err)
					}
					server := grpc.NewServer()
					csi.RegisterNodeServer(server, backend)
					go server.Serve(listener)
					defer server.Stop()
				}
				service := NewPodVMNodeService(path, "lab", client)
				service.operationTimeout = 200 * time.Millisecond
				service.retryDelay = time.Millisecond
				if tc.ownership {
					service.OwnershipSocket = filepath.Join(t.TempDir(), "absent.sock")
				}
				reproduce := service.ReproduceNodeStageVolume
				if !stage {
					reproduce = service.ReproduceNodePublishVolume
				}
				started := time.Now()
				if tc.concurrent {
					done := make(chan struct{})
					go func() { reproduce(&original); close(done) }()
					select {
					case <-backend.started:
					case <-time.After(time.Second):
						t.Fatal("stage backend did not start")
					}
					reproduce(&original)
					<-done
				} else {
					reproduce(&original)
				}
				backend.mu.Lock()
				attempts := backend.attempts
				backend.mu.Unlock()
				if tc.name == "delayed-device" && attempts != 3 {
					t.Fatal("transient device was not retried to readiness")
				}
				if tc.concurrent && attempts != 1 {
					t.Fatal("concurrent stage reached the backend twice")
				}
				if (tc.malformed || tc.credentials) && attempts != 0 {
					t.Fatal("unsafe request reached backend")
				}
				if tc.name == "generic" && attempts != 1 {
					t.Fatal("non-transient failure was retried")
				}
				if time.Since(started) > 2*time.Second {
					t.Fatal("guest stage did not stop at its bound")
				}
				select {
				case report := <-reports:
					if tc.foreign || tc.changedStaging || tc.changedState {
						t.Fatal("status changed a replacement registration or later operation")
					}
					expected := api.NodeStageVolumeApplied
					reason := tc.reason
					if !stage {
						expected = api.NodePublishVolumeApplied
						reason = strings.ReplaceAll(reason, "GuestStage", "GuestPublish")
					}
					if reason != "" {
						expected = "nodeStageVolumeFailed"
						if !stage {
							expected = "nodePublishVolumeFailed"
						}
					}
					if report.Status.State != expected || report.Status.Reason != reason {
						t.Fatal("wrong safe stage result")
					}
					value, _ := json.Marshal(report.Status)
					if strings.Contains(string(value), "do-not-expose") {
						t.Fatal("backend input leaked into status")
					}
				default:
					if !tc.foreign && !tc.changedStaging && !tc.changedState {
						t.Fatal("guest operation produced no status")
					}
				}
			})
		}
	}
}

func TestLabGuestDeviceCountsExposeNoDeviceIdentifiers(t *testing.T) {
	root := t.TempDir()
	devices := []struct{ name, vendor, model string }{
		{"0:0:0:0", "MSFT", "Virtual Disk"},
		{"4:0:0:1", "MSFT", "VIRTUAL DISK"},
		{"9:0:0:2", "do-not-expose", "private-device-description"},
		{"host0", "MSFT", "Virtual Disk"},
		{"-1:0:0:0", "MSFT", "Virtual Disk"},
	}
	for _, device := range devices {
		dir := filepath.Join(root, device.name)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "vendor"), []byte(device.vendor), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "model"), []byte(device.model), 0600); err != nil {
			t.Fatal(err)
		}
	}
	got := labGuestDeviceCounts(root)
	if !got.DeviceProbeAvailable || got.ScsiDeviceCount != 3 || got.LowScsiHostCount != 1 || got.AzureDiskCount != 2 {
		t.Fatal("wrong bounded guest device counts")
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "do-not-expose") || strings.Contains(string(raw), "private-device-description") {
		t.Fatal("guest device identifiers leaked")
	}
	missing := labGuestDeviceCounts(filepath.Join(root, "missing"))
	if missing.DeviceProbeAvailable || missing.ScsiDeviceCount != 0 {
		t.Fatal("missing device probe falsely passed")
	}
}

// One reconciliation must complete both operations without another watch event.
func TestLabStagePublishHandoffWithoutWatchEvent(t *testing.T) {
	for _, change := range []string{"none", "pod", "volume", "vm", "target", "staging", "object", "namespace", "state", "read-error", "stage-failed"} {
		t.Run(change, func(t *testing.T) {
			t.Setenv("POD_NAME", "lab-pod")
			t.Setenv("POD_NAME_SPACE", "lab-guest")
			original := api.PeerpodVolume{ObjectMeta: metav1.ObjectMeta{Name: "lab-volume", Namespace: "lab", UID: "01234567-89ab-4cde-8f01-23456789abcd", ResourceVersion: "1"}}
			original.Spec.PodName = "lab-pod"
			original.Spec.PodNamespace = "lab-guest"
			original.Spec.PodUID = "11111111-1111-4111-8111-111111111111"
			original.Spec.NodeName = "lab-worker"
			original.Spec.VolumeID = "lab-volume"
			original.Spec.VMID = "lab-vm"
			original.Spec.TargetPath = "/var/lib/kubelet/pods/" + original.Spec.PodUID + "/volumes/kubernetes.io~csi/lab-volume/mount"
			original.Spec.StagingTargetPath = "/var/lib/kubelet/plugins/lab/globalmount"
			original.Spec.WrapperNodeStageVolumeReq = `{"volumeId":"lab-volume"}`
			original.Spec.WrapperNodePublishVolumeReq = `{"volumeId":"lab-volume"}`
			original.Spec.WrapperControllerPublishVolumeRes = `{"publishContext":{"LUN":"0"}}`
			original.Status.State = api.ControllerPublishVolumeApplied
			var mu sync.Mutex
			latest := original.DeepCopy()
			writes := 0
			apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				if r.Method == http.MethodGet {
					reply := latest.DeepCopy()
					if reply.Status.State == api.NodeStageVolumeApplied {
						switch change {
						case "pod":
							reply.Spec.PodUID = "ffffffff-ffff-4fff-8fff-ffffffffffff"
						case "volume":
							reply.Spec.VolumeID = "foreign-volume"
						case "vm":
							reply.Spec.VMID = "foreign-vm"
						case "target":
							reply.Spec.TargetPath = "/foreign/mount"
						case "staging":
							reply.Spec.StagingTargetPath = "/foreign/staging"
						case "object":
							reply.UID = "ffffffff-ffff-4fff-8fff-ffffffffffff"
						case "namespace":
							reply.Spec.PodNamespace = "foreign-guest"
						case "state":
							reply.Status.State = api.NodeUnpublishVolumeCached
						case "read-error":
							w.WriteHeader(http.StatusForbidden)
							return
						}
					}
					json.NewEncoder(w).Encode(reply)
					return
				}
				if r.Method != http.MethodPut || !strings.HasSuffix(r.URL.Path, "/status") {
					t.Error("unexpected API mutation")
					w.WriteHeader(500)
					return
				}
				var update api.PeerpodVolume
				if err := json.NewDecoder(r.Body).Decode(&update); err != nil {
					t.Error(err)
					w.WriteHeader(500)
					return
				}
				latest = update.DeepCopy()
				writes++
				json.NewEncoder(w).Encode(latest)
			}))
			defer apiServer.Close()
			client, err := peerclient.NewForConfig(&rest.Config{Host: apiServer.URL})
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "backend.sock")
			listener, err := net.Listen("unix", path)
			if err != nil {
				t.Fatal(err)
			}
			backend := &labStageBackend{}
			if change == "stage-failed" {
				backend.failure = status.Error(codes.PermissionDenied, "do-not-expose")
			}
			server := grpc.NewServer()
			csi.RegisterNodeServer(server, backend)
			go server.Serve(listener)
			defer server.Stop()
			service := NewPodVMNodeService(path, "lab", client)
			service.operationTimeout = 200 * time.Millisecond
			// Deliberately send no informer event after this call.
			service.SyncHandler(original.DeepCopy())
			mu.Lock()
			state := latest.Status.State
			count := writes
			mu.Unlock()
			backend.mu.Lock()
			attempts := backend.attempts
			backend.mu.Unlock()
			if change == "none" {
				if state != api.NodePublishVolumeApplied || attempts != 2 || count != 2 {
					t.Fatal("stage did not hand off to publish without another watch event")
				}
				// A stale stage event must not publish the disk again.
				service.SyncHandler(original.DeepCopy())
				backend.mu.Lock()
				after := backend.attempts
				backend.mu.Unlock()
				if after != attempts {
					t.Fatal("stale stage event reached the backend")
				}
			} else if attempts != 1 || count != 1 {
				t.Fatal("failed or changed registration reached publish")
			}
		})
	}
}

// The Linux image build runs this real socket test as root.
func TestLabOwnershipClientChecksIdentityAndSafeResponse(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-only socket test; runs in the Linux build")
	}
	for _, mode := range []string{"initialized", "verified", "denied", "unknown", "extra", "oversized", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "owner.sock")
			listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			if os.Chmod(path, 0600) != nil {
				t.Fatal("socket mode failed")
			}
			peer := &api.PeerpodVolume{}
			peer.Spec.PodUID = "01234567-89ab-4cde-8fab-0123456789ab"
			peer.Spec.VolumeID = "lab-volume"
			peer.Spec.StagingTargetPath = "/lab/stage"
			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, e := listener.AcceptUnix()
				if e != nil {
					return
				}
				defer conn.Close()
				raw, e := io.ReadAll(conn)
				if e != nil {
					return
				}
				var req map[string]interface{}
				if json.Unmarshal(raw, &req) != nil || len(req) != 4 ||
					req["podUID"] != peer.Spec.PodUID || req["volumeID"] != "approved-cloud-disk" || req["stagingPath"] != peer.Spec.StagingTargetPath {
					t.Error("ownership request identity changed")
					return
				}
				response := map[string]interface{}{"version": 1, "reason": "GuestOwnershipInitialized"}
				switch mode {
				case "verified":
					response["reason"] = "GuestOwnershipVerified"
				case "denied":
					response["reason"] = "GuestOwnershipMetadataRejected"
				case "unknown":
					response["reason"] = "do-not-expose"
				case "extra":
					response["input"] = "do-not-expose"
				case "oversized":
					response["reason"] = strings.Repeat("x", 2048)
				case "timeout":
					time.Sleep(100 * time.Millisecond)
					return
				}
				_ = json.NewEncoder(conn).Encode(response)
			}()
			timeout := time.Second
			if mode == "timeout" {
				timeout = 50 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			result, e := requestLabOwnership(ctx, path, peer, "approved-cloud-disk")
			if mode == "initialized" || mode == "verified" {
				if e != nil || !ownershipSuccess(result) {
					t.Fatal("approved ownership response rejected")
				}
			} else if e == nil || strings.Contains(e.Error(), "do-not-expose") {
				t.Fatal("unsafe ownership response accepted or exposed")
			}
			<-done
		})
	}
}
func TestLabOwnershipSuccessSurvivesPublishStatus(t *testing.T) {
	for _, reason := range []string{"GuestOwnershipInitialized", "GuestOwnershipVerified"} {
		original := api.PeerpodVolume{ObjectMeta: metav1.ObjectMeta{Name: "lab-volume", Namespace: "lab", ResourceVersion: "1"}}
		original.Status.State = api.NodeStageVolumeApplied
		original.Status.Reason = reason
		var report api.PeerpodVolume
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodGet {
				json.NewEncoder(w).Encode(original)
				return
			}
			if json.NewDecoder(r.Body).Decode(&report) != nil {
				t.Error("invalid report")
			}
			json.NewEncoder(w).Encode(report)
		}))
		client, e := peerclient.NewForConfig(&rest.Config{Host: server.URL})
		if e != nil {
			t.Fatal(e)
		}
		service := NewPodVMNodeService("unused", "lab", client)
		service.reportVolumeResult(&original, false, "")
		server.Close()
		if report.Status.State != api.NodePublishVolumeApplied || report.Status.Reason != reason {
			t.Fatal("ownership evidence lost on publish")
		}
	}
}

// The wrapper record is keyed by PV name; the CSI request carries the cloud ID.
func TestLabOwnershipUsesCachedStageCloudIdentity(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-only protocol test; runs in the Linux build")
	}
	original := api.PeerpodVolume{ObjectMeta: metav1.ObjectMeta{Name: "pvc-lab", Namespace: "lab", ResourceVersion: "1"}}
	original.Spec.PodUID = "01234567-89ab-4cde-8fab-0123456789ab"
	original.Spec.VolumeID = "pvc-lab"
	original.Spec.VolumeName = "pvc-lab"
	original.Spec.StagingTargetPath = "/lab/stage"
	original.Spec.WrapperNodeStageVolumeReq = `{"volumeId":"approved-cloud-disk"}`
	original.Spec.WrapperControllerPublishVolumeRes = `{"publishContext":{"LUN":"0"}}`
	original.Status.State = api.ControllerPublishVolumeApplied
	var report api.PeerpodVolume
	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			json.NewEncoder(w).Encode(original)
			return
		}
		if json.NewDecoder(r.Body).Decode(&report) != nil {
			t.Error("invalid status")
		}
		json.NewEncoder(w).Encode(report)
	}))
	defer apiServer.Close()
	client, e := peerclient.NewForConfig(&rest.Config{Host: apiServer.URL})
	if e != nil {
		t.Fatal(e)
	}
	backendPath := filepath.Join(t.TempDir(), "backend.sock")
	listener, e := net.Listen("unix", backendPath)
	if e != nil {
		t.Fatal(e)
	}
	backend := &labStageBackend{}
	server := grpc.NewServer()
	csi.RegisterNodeServer(server, backend)
	go server.Serve(listener)
	defer server.Stop()
	ownerPath := filepath.Join(t.TempDir(), "owner.sock")
	owner, e := net.ListenUnix("unix", &net.UnixAddr{Name: ownerPath, Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	defer owner.Close()
	if os.Chmod(ownerPath, 0600) != nil {
		t.Fatal("socket mode failed")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, e := owner.AcceptUnix()
		if e != nil {
			return
		}
		defer conn.Close()
		raw, e := io.ReadAll(conn)
		if e != nil {
			return
		}
		var r map[string]interface{}
		if json.Unmarshal(raw, &r) != nil || r["volumeID"] != "approved-cloud-disk" || r["podUID"] != original.Spec.PodUID {
			t.Error("PV record name replaced the approved cloud ID")
			return
		}
		_ = json.NewEncoder(conn).Encode(map[string]interface{}{"version": 1, "reason": "GuestOwnershipInitialized"})
	}()
	service := NewPodVMNodeService(backendPath, "lab", client)
	service.OwnershipSocket = ownerPath
	service.operationTimeout = time.Second
	service.ReproduceNodeStageVolume(&original)
	<-done
	if report.Status.State != api.NodeStageVolumeApplied || report.Status.Reason != "GuestOwnershipInitialized" {
		t.Fatal("approved cloud disk did not pass ownership gate")
	}
	if original.Spec.VolumeID != "pvc-lab" {
		t.Fatal("wrapper record identity was changed")
	}
}

func TestLabOwnershipStartupDiagnosticIsBoundedAndSafe(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-only diagnostic test; runs in the Linux build")
	}
	dir := t.TempDir()
	socket := filepath.Join(dir, "owner.sock")
	path := filepath.Join(dir, "ownership-failure")
	for _, tc := range []struct {
		body, want string
		mode       os.FileMode
	}{
		{"GuestOwnershipSocketDirectoryRejected\n", "GuestOwnershipSocketDirectoryRejected", 0600},
		{"do-not-expose", "", 0600}, {"GuestOwnershipInitialized", "", 0600},
		{strings.Repeat("x", 100), "", 0600}, {"GuestOwnershipRejected", "", 0644},
	} {
		if os.WriteFile(path, []byte(tc.body), tc.mode) != nil || os.Chmod(path, tc.mode) != nil {
			t.Fatal("fixture failed")
		}
		if readOwnershipStartupFailure(socket) != tc.want {
			t.Fatal("unsafe startup diagnostic accepted or safe reason lost")
		}
		if os.Remove(path) != nil {
			t.Fatal("fixture cleanup failed")
		}
	}
	if os.Symlink("/unread", path) != nil {
		t.Fatal("fixture failed")
	}
	if readOwnershipStartupFailure(socket) != "" {
		t.Fatal("diagnostic followed a symlink")
	}
}

func TestLabDeviceStartupReasonsAreFailureOnly(t *testing.T) {
	for _, check := range []string{"EntryLimit", "HostLayout", "Address", "SysfsPath", "Controller", "Vendor", "Model", "BlockShape", "ClassPath", "Partition", "DeviceNode", "DuplicateLUN", "LinkDirectory", "LinkConflict", "LinkCreate"} {
		reason := "GuestOwnershipDevice" + check + "Rejected"
		if !ownershipStartupFailures[reason] || ownershipSuccess(reason) || len(reason) > 64 {
			t.Fatal("invalid device failure", reason)
		}
	}
	if ownershipStartupFailures["GuestOwnershipDeviceprivate-inputRejected"] {
		t.Fatal("unknown reason accepted")
	}
}

func labThreePlanFixture(t *testing.T) ([]LabVolume, []api.PeerpodVolume, string, string, string) {
	t.Helper()
	pod := "01234567-89ab-4cde-8fab-0123456789ab"
	ns := "saw-ppvc-0123456789abcdef"
	node := "lab-worker"
	volumes := []LabVolume{}
	records := []api.PeerpodVolume{}
	marshal := func(v interface {
		Reset()
		String() string
		ProtoMessage()
	}) string {
		raw, e := (&jsonpb.Marshaler{}).MarshalToString(v)
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	for i, role := range []string{"work", "gate", "audit"} {
		v := LabVolume{Role: role, PVName: "pvc-" + role, PVUID: fmt.Sprintf("10000000-0000-4000-8000-%012d", i), ClaimName: "public-" + role, ClaimUID: fmt.Sprintf("20000000-0000-4000-8000-%012d", i), RecordUID: fmt.Sprintf("30000000-0000-4000-8000-%012d", i), VolumeID: "/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/lab-rg/providers/Microsoft.Compute/disks/pvc-" + role, ReadOnly: role == "gate"}
		stage := "/var/lib/kubelet/plugins/kubernetes.io/csi/" + ns + ".disk.csi.saw.redhat.com/" + strings.Repeat(fmt.Sprint(i+1), 64) + "/globalmount"
		target := "/var/lib/kubelet/pods/" + pod + "/volumes/kubernetes.io~csi/" + v.PVName + "/mount"
		vc := map[string]string{"csi.storage.k8s.io/pv/name": v.PVName, "csi.storage.k8s.io/pvc/name": v.ClaimName, "csi.storage.k8s.io/pvc/namespace": "saw-ppvc-probe-0123456789abcdef"}
		cap := &csi.VolumeCapability{AccessType: &csi.VolumeCapability_Mount{Mount: &csi.VolumeCapability_MountVolume{}}}
		record := api.PeerpodVolume{ObjectMeta: metav1.ObjectMeta{Name: v.PVName, Namespace: ns, UID: types.UID(v.RecordUID)}, Spec: api.PeerpodVolumeSpec{PodUID: pod, PodName: "storage-mount-lab", PodNamespace: vc["csi.storage.k8s.io/pvc/namespace"], NodeName: node, NodeID: node, VolumeName: v.PVName, VolumeID: v.PVName, VMID: "/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/lab-rg/providers/Microsoft.Compute/virtualMachines/podvm-storage-mount-lab-01234567", StagingTargetPath: stage, TargetPath: target}, Status: api.PeerpodVolumeStatus{State: api.ControllerPublishVolumeApplied}}
		record.Spec.WrapperControllerPublishVolumeReq = marshal(&csi.ControllerPublishVolumeRequest{VolumeId: v.VolumeID, VolumeContext: vc, VolumeCapability: cap})
		record.Spec.WrapperNodeStageVolumeReq = marshal(&csi.NodeStageVolumeRequest{VolumeId: v.VolumeID, StagingTargetPath: stage, VolumeContext: vc, VolumeCapability: cap})
		record.Spec.WrapperNodePublishVolumeReq = marshal(&csi.NodePublishVolumeRequest{VolumeId: v.VolumeID, StagingTargetPath: stage, TargetPath: target, Readonly: v.ReadOnly, VolumeContext: vc, VolumeCapability: cap})
		record.Spec.WrapperControllerPublishVolumeRes = fmt.Sprintf(`{"publishContext":{"LUN":"%d"}}`, i)
		volumes = append(volumes, v)
		records = append(records, record)
	}
	return volumes, records, pod, ns, node
}
func TestLabThreeVolumePlanBindsEachRecordAndResponse(t *testing.T) {
	volumes, records, pod, ns, node := labThreePlanFixture(t)
	raw, _ := json.Marshal(volumes)
	parsed, e := ParseLabVolumes(string(raw))
	if e != nil || len(parsed) != 3 {
		t.Fatal("valid plan rejected", e)
	}
	plan, ready, e := buildLabVolumePlan(volumes, records, pod, ns, node)
	if e != nil || !ready || len(plan.Volumes) != 3 {
		t.Fatal("valid records rejected", e)
	}
	service := &PodVMNodeService{LabVolumes: volumes, labPlan: plan}
	for i, record := range records {
		var stage csi.NodeStageVolumeRequest
		var publish csi.NodePublishVolumeRequest
		decoder := &jsonpb.Unmarshaler{}
		if decoder.Unmarshal(strings.NewReader(record.Spec.WrapperNodeStageVolumeReq), &stage) != nil || decoder.Unmarshal(strings.NewReader(record.Spec.WrapperNodePublishVolumeReq), &publish) != nil {
			t.Fatal("fixture invalid")
		}
		stage.PublishContext = map[string]string{"LUN": fmt.Sprint(i)}
		publish.PublishContext = stage.PublishContext
		if !service.validLabVolumeOperation(&record, &stage, true) || !service.validLabVolumeOperation(&record, &publish, false) {
			t.Fatal("approved operation rejected")
		}
		publish.Readonly = !publish.Readonly
		if service.validLabVolumeOperation(&record, &publish, false) {
			t.Fatal("changed mount mode accepted")
		}
		record.Spec.VMID += "foreign"
		if service.validLabVolumeOperation(&record, &stage, true) {
			t.Fatal("changed VM accepted")
		}
	}
}
func TestLabThreeVolumePlanRejectsForeignOrAmbiguousInputs(t *testing.T) {
	for _, change := range []string{"duplicate-lun", "foreign-disk", "foreign-record", "foreign-pod", "foreign-claim", "foreign-vm", "wrong-target", "wrong-stage", "wrong-mode", "request-secret", "response-duplicate", "extra-record"} {
		t.Run(change, func(t *testing.T) {
			volumes, records, pod, ns, node := labThreePlanFixture(t)
			r := &records[1]
			switch change {
			case "duplicate-lun":
				r.Spec.WrapperControllerPublishVolumeRes = `{"publishContext":{"LUN":"0"}}`
			case "foreign-disk":
				r.Spec.WrapperNodeStageVolumeReq = strings.Replace(r.Spec.WrapperNodeStageVolumeReq, "pvc-gate", "foreign", 1)
			case "foreign-record":
				r.UID = types.UID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
			case "foreign-pod":
				r.Spec.PodUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
			case "foreign-claim":
				r.Spec.WrapperNodeStageVolumeReq = strings.Replace(r.Spec.WrapperNodeStageVolumeReq, "public-gate", "foreign-claim", 1)
			case "foreign-vm":
				r.Spec.VMID = strings.Replace(r.Spec.VMID, "01234567", "12345678", 1)
			case "wrong-target":
				r.Spec.TargetPath = records[0].Spec.TargetPath
			case "wrong-stage":
				r.Spec.StagingTargetPath = "/foreign"
			case "wrong-mode":
				volumes[1].ReadOnly = false
			case "request-secret":
				r.Spec.WrapperNodeStageVolumeReq = strings.TrimSuffix(r.Spec.WrapperNodeStageVolumeReq, "}") + `,"secrets":{"api_key":"private-input"}}`
			case "response-duplicate":
				r.Spec.WrapperControllerPublishVolumeRes = `{"publishContext":{"LUN":"0","LUN":"1"}}`
			case "extra-record":
				records = append(records, records[0])
			}
			if _, _, e := buildLabVolumePlan(volumes, records, pod, ns, node); e == nil || strings.Contains(e.Error(), "private-input") {
				t.Fatal("unsafe plan accepted or input exposed")
			}
		})
	}
}
func TestLabThreeVolumePlanWaitsForAllResponses(t *testing.T) {
	volumes, records, pod, ns, node := labThreePlanFixture(t)
	if _, ready, e := buildLabVolumePlan(volumes, records[:2], pod, ns, node); e != nil || ready {
		t.Fatal("incomplete record set accepted")
	}
	records[1].Status.State = api.PeerPodVSIRunning
	if _, ready, e := buildLabVolumePlan(volumes, records, pod, ns, node); e != nil || ready {
		t.Fatal("incomplete publish set accepted")
	}
}
func TestLabThreeVolumeJSONRejectsMissingOrSecretFields(t *testing.T) {
	v, _, _, _, _ := labThreePlanFixture(t)
	raw, _ := json.Marshal(v)
	for _, input := range []string{string(raw) + "{}", strings.Replace(string(raw), `"role":"work"`, `"role":"work","role":"gate"`, 1), strings.Replace(string(raw), `,"readOnly":false`, "", 1), strings.Replace(string(raw), `"readOnly":false`, `"readOnly":null`, 1), strings.Replace(string(raw), `"role":"work"`, `"role":"work","api_key":"private-input"`, 1)} {
		if _, e := ParseLabVolumes(input); e == nil || strings.Contains(e.Error(), "private-input") {
			t.Fatal("ambiguous input accepted or exposed")
		}
	}
}

func TestLabVolumePlanPublicationNeverReplacesExistingPath(t *testing.T) {
	for _, kind := range []string{"new", "existing", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			directory := t.TempDir()
			path := filepath.Join(directory, "volume-plan.json")
			raw := []byte(`{"version":1}`)
			if kind == "existing" {
				if e := os.WriteFile(path, []byte("preserve"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			if kind == "symlink" {
				target := filepath.Join(directory, "foreign")
				if e := os.WriteFile(target, []byte("preserve"), 0600); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(target, path); e != nil {
					t.Fatal(e)
				}
			}
			e := publishLabVolumePlan(directory, raw)
			if (e == nil) != (kind == "new") {
				t.Fatal("wrong publication decision", e)
			}
			content, readErr := os.ReadFile(path)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if kind == "new" {
				info, e := os.Lstat(path)
				if e != nil || info.Mode().Perm() != 0600 || string(content) != string(raw) {
					t.Fatal("published bytes or mode changed")
				}
			} else if string(content) != "preserve" {
				t.Fatal("foreign path replaced")
			}
		})
	}
}

func TestLabInitialRecordSetRejectsUnknownBeforeUpdates(t *testing.T) {
	config, records, pod, ns, _ := labThreePlanFixture(t)
	if CheckLabVolumeRecords(config, records, pod, ns) != nil {
		t.Fatal("approved initial records rejected")
	}
	records[1].Name = "foreign-record"
	if CheckLabVolumeRecords(config, records, pod, ns) == nil {
		t.Fatal("foreign initial record accepted")
	}
}

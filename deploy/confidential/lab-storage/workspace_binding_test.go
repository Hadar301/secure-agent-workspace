// SPDX-License-Identifier: Apache-2.0
package wrapper

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	authentication "k8s.io/api/authentication/v1"
	"k8s.io/client-go/rest"
)

func workspaceFixture() *WorkspaceBinding {
	return &WorkspaceBinding{SchemaVersion: 1, Registration: "fedcba9876543210", Namespace: "saw-alice",
		NamespaceUID: "11111111-1111-4111-8111-111111111111", ServiceAccount: "storage-guest",
		ServiceAccountUID: "22222222-2222-4222-8222-222222222222", TransportNamespace: "saw-ppvc-0123456789abcdef",
		TransportNamespaceUID: "33333333-3333-4333-8333-333333333333", APIServer: "https://api.example.test:6443",
		APICA_SHA256: strings.Repeat("a", 64), Claims: []string{"work", "gate", "audit"}}
}
func TestWorkspaceBindingClosedShape(t *testing.T) {
	b := workspaceFixture()
	raw, _ := json.Marshal(b)
	if _, e := ParseWorkspaceBinding(string(raw)); e != nil {
		t.Fatal("valid binding rejected")
	}
	for _, bad := range []string{string(raw[:len(raw)-1]) + `,"foreign":"private-input"}`,
		string(raw[:len(raw)-1]) + `,"schemaVersion":1}`, strings.Replace(string(raw), `"namespace":`, `"Namespace":`, 1),
		strings.Replace(string(raw), `"schemaVersion":1`, `"schemaVersion":null`, 1),
		string(raw) + ` {}`, `null`} {
		if _, e := ParseWorkspaceBinding(bad); e != workspaceRejected {
			t.Fatal("ambiguous binding accepted")
		}
	}
	for _, change := range []func(*WorkspaceBinding){
		func(x *WorkspaceBinding) { x.NamespaceUID = "not-a-uid" },
		func(x *WorkspaceBinding) { x.Namespace = "saw-ppvc-probe-0123456789abcdef" },
		func(x *WorkspaceBinding) { x.ServiceAccountUID = x.NamespaceUID },
		func(x *WorkspaceBinding) { x.Claims = []string{"work", "work", "audit"} },
		func(x *WorkspaceBinding) { x.Claims = []string{"work", "gate", "../foreign"} },
		func(x *WorkspaceBinding) { x.Registration = "*" },
		func(x *WorkspaceBinding) { x.APIServer = "http://api.example.test" },
		func(x *WorkspaceBinding) { x.APIServer = "https://user:private-input@api.example.test" },
		func(x *WorkspaceBinding) { x.APIServer = "https://api.example.test?private-input" },
		func(x *WorkspaceBinding) { x.APICA_SHA256 = "" },
	} {
		x := workspaceFixture()
		change(x)
		raw, _ := json.Marshal(x)
		if _, e := ParseWorkspaceBinding(string(raw)); e != workspaceRejected {
			t.Fatal("invalid authority accepted")
		}
	}
}
func workspaceServer(t *testing.T, b *WorkspaceBinding, fn http.HandlerFunc) (*httptest.Server, *rest.Config) {
	t.Helper()
	server := httptest.NewTLSServer(fn)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	sum := sha256.Sum256(ca)
	b.APIServer, b.APICA_SHA256 = server.URL, hex.EncodeToString(sum[:])
	return server, &rest.Config{Host: server.URL, TLSClientConfig: rest.TLSClientConfig{CAData: ca}, BearerToken: "synthetic-token"}
}
func TestWorkspaceGuestUsesVerifiedBoundIdentity(t *testing.T) {
	for _, kind := range []string{"valid", "foreign-account", "replacement-account", "unbound", "foreign-pod", "ambiguous-pod", "api-denied"} {
		t.Run(kind, func(t *testing.T) {
			b := workspaceFixture()
			uid := "44444444-4444-4444-8444-444444444444"
			server, cfg := workspaceServer(t, b, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.URL.Path != "/apis/authentication.k8s.io/v1/selfsubjectreviews" || r.Header.Get("Authorization") != "Bearer synthetic-token" {
					t.Error("unexpected identity request")
				}
				w.Header().Set("Content-Type", "application/json")
				if kind == "api-denied" {
					w.WriteHeader(403)
					fmt.Fprint(w, `{"message":"private-input"}`)
					return
				}
				user := authentication.UserInfo{Username: "system:serviceaccount:saw-alice:storage-guest", UID: b.ServiceAccountUID,
					Extra: map[string]authentication.ExtraValue{"authentication.kubernetes.io/pod-name": {"workspace-notebook"}, "authentication.kubernetes.io/pod-uid": {uid}}}
				switch kind {
				case "foreign-account":
					user.Username = "private-input"
				case "replacement-account":
					user.UID = b.NamespaceUID
				case "unbound":
					user.Extra = nil
				case "foreign-pod":
					user.Extra["authentication.kubernetes.io/pod-uid"] = []string{b.NamespaceUID}
				case "ambiguous-pod":
					user.Extra["authentication.kubernetes.io/pod-name"] = []string{"workspace-notebook", "foreign"}
				}
				review := authentication.SelfSubjectReview{}
				review.APIVersion, review.Kind = "authentication.k8s.io/v1", "SelfSubjectReview"
				review.Status.UserInfo = user
				json.NewEncoder(w).Encode(review)
			})
			defer server.Close()
			e := b.VerifyGuest(context.Background(), cfg, "workspace-notebook", uid)
			if kind == "valid" {
				if e != nil {
					t.Fatal(e)
				}
			} else if e == nil || strings.Contains(e.Error(), "private-input") {
				t.Fatal("unsafe identity accepted or exposed")
			}
		})
	}
}
func TestWorkspaceRejectsTrustChangeBeforeSendingToken(t *testing.T) {
	for _, kind := range []string{"ca", "insecure", "host", "server-name", "client-certificate"} {
		b := workspaceFixture()
		calls := 0
		server, cfg := workspaceServer(t, b, func(w http.ResponseWriter, r *http.Request) { calls++; w.WriteHeader(500) })
		switch kind {
		case "ca":
			b.APICA_SHA256 = strings.Repeat("0", 64)
		case "insecure":
			cfg.Insecure = true
		case "host":
			cfg.Host = "https://foreign.example.test"
		case "server-name":
			cfg.ServerName = "foreign.example.test"
		case "client-certificate":
			cfg.CertData = []byte("private-input")
		}
		e := b.VerifyGuest(context.Background(), cfg, "workspace-notebook", "44444444-4444-4444-8444-444444444444")
		server.Close()
		if e != workspaceRejected || calls != 0 {
			t.Fatal("changed trust reached identity endpoint")
		}
	}
}
func TestWorkspaceObjectUIDsAreReadByExactName(t *testing.T) {
	for _, kind := range []string{"valid", "recreated-namespace", "recreated-account", "terminating", "api-denied"} {
		b := workspaceFixture()
		calls := 0
		server, cfg := workspaceServer(t, b, func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.Header().Set("Content-Type", "application/json")
			if r.Method != "GET" {
				t.Error("unexpected object mutation")
			}
			uid, objectKind, name := b.NamespaceUID, "Namespace", b.Namespace
			switch r.URL.Path {
			case "/api/v1/namespaces/" + b.Namespace:
				if kind == "recreated-namespace" {
					uid = b.ServiceAccountUID
				}
			case "/api/v1/namespaces/" + b.TransportNamespace:
				uid, name = b.TransportNamespaceUID, b.TransportNamespace
			case "/api/v1/namespaces/" + b.Namespace + "/serviceaccounts/" + b.ServiceAccount:
				uid, objectKind, name = b.ServiceAccountUID, "ServiceAccount", b.ServiceAccount
				if kind == "recreated-account" {
					uid = b.NamespaceUID
				}
			default:
				t.Error("unexpected object read")
			}
			if kind == "api-denied" {
				w.WriteHeader(403)
				fmt.Fprint(w, `{"message":"private-input"}`)
				return
			}
			meta := map[string]any{"uid": uid, "name": name}
			if kind == "terminating" {
				meta["deletionTimestamp"] = "2026-01-01T00:00:00Z"
			}
			json.NewEncoder(w).Encode(map[string]any{"apiVersion": "v1", "kind": objectKind, "metadata": meta})
		})
		e := b.VerifyObjects(context.Background(), cfg)
		server.Close()
		if kind == "valid" {
			if e != nil || calls != 3 {
				t.Fatal("exact object verification failed")
			}
		} else if e == nil || strings.Contains(e.Error(), "private-input") {
			t.Fatal("unsafe authority accepted or exposed")
		}
	}
}
func TestWorkspaceClaimScopeIsExact(t *testing.T) {
	b := workspaceFixture()
	for _, kind := range []string{"valid", "foreign-namespace", "unknown-claim", "foreign-transport", "secret", "not-peerpod"} {
		control := b.TransportNamespace
		req := &csi.CreateVolumeRequest{Parameters: map[string]string{"csi.storage.k8s.io/pvc/namespace": b.Namespace, "csi.storage.k8s.io/pvc/name": "work", "peerpod": "true"}}
		switch kind {
		case "foreign-namespace":
			req.Parameters["csi.storage.k8s.io/pvc/namespace"] = "foreign"
		case "unknown-claim":
			req.Parameters["csi.storage.k8s.io/pvc/name"] = "foreign"
		case "foreign-transport":
			control = "foreign"
		case "secret":
			req.Secrets = map[string]string{"api_key": "synthetic"}
		case "not-peerpod":
			delete(req.Parameters, "peerpod")
		}
		e := b.ClaimAllowed(control, req)
		if (kind == "valid") != (e == nil) {
			t.Fatal("incorrect claim scope decision")
		}
	}
}

func TestWorkspacePlanBindsExactGuestAndClaims(t *testing.T) {
	for _, kind := range []string{"valid", "foreign-pod", "foreign-namespace", "foreign-vm", "foreign-claim", "no-binding"} {
		volumes, records, pod, control, node := labThreePlanFixture(t)
		b := workspaceFixture()
		for i, v := range volumes {
			b.Claims[i] = v.ClaimName
		}
		for i, record := range records {
			raw, _ := json.Marshal(record)
			s := strings.ReplaceAll(string(raw), "saw-ppvc-probe-0123456789abcdef", b.Namespace)
			s = strings.ReplaceAll(s, "storage-mount-lab", "workspace-notebook")
			if json.Unmarshal([]byte(s), &records[i]) != nil {
				t.Fatal("invalid synthetic record")
			}
		}
		switch kind {
		case "foreign-pod":
			records[0].Spec.PodName = "foreign"
		case "foreign-namespace":
			records[0].Spec.PodNamespace = "foreign"
		case "foreign-vm":
			records[0].Spec.VMID = strings.ReplaceAll(records[0].Spec.VMID, "workspace-notebook", "foreign")
		case "foreign-claim":
			b.Claims[0] = "foreign"
		case "no-binding":
			b = nil
		}
		plan, ready, e := buildScopedVolumePlan(volumes, records, pod, control, node, b, "workspace-notebook")
		if kind == "valid" {
			if e != nil || !ready || len(plan.Volumes) != 3 {
				t.Fatal("exact workspace rejected", e)
			}
		} else if e == nil {
			t.Fatal("foreign plan accepted")
		}
	}
}

func TestWorkspaceCreateBindsCurrentClaimUID(t *testing.T) {
	for _, kind := range []string{"valid", "replacement", "foreign-class", "block", "multi-writer", "foreign-volume", "api-denied"} {
		b := workspaceFixture()
		uid := "44444444-4444-4444-8444-444444444444"
		req := &csi.CreateVolumeRequest{Name: "pvc-" + uid, Parameters: map[string]string{"csi.storage.k8s.io/pvc/namespace": b.Namespace, "csi.storage.k8s.io/pvc/name": "work", "peerpod": "true"}}
		server, cfg := workspaceServer(t, b, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.URL.Path != "/api/v1/namespaces/saw-alice/persistentvolumeclaims/work" {
				t.Error("unexpected claim request")
			}
			w.Header().Set("Content-Type", "application/json")
			if kind == "api-denied" {
				w.WriteHeader(403)
				fmt.Fprint(w, `{"message":"private-input"}`)
				return
			}
			actual := uid
			spec := map[string]any{"storageClassName": b.TransportNamespace, "accessModes": []string{"ReadWriteOnce"}, "volumeMode": "Filesystem"}
			switch kind {
			case "replacement":
				actual = b.NamespaceUID
			case "foreign-class":
				spec["storageClassName"] = "foreign"
			case "block":
				spec["volumeMode"] = "Block"
			case "multi-writer":
				spec["accessModes"] = []string{"ReadWriteMany"}
			case "foreign-volume":
				spec["volumeName"] = "foreign"
			}
			json.NewEncoder(w).Encode(map[string]any{"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": map[string]any{"name": "work", "uid": actual}, "spec": spec})
		})
		e := b.VerifyClaim(context.Background(), cfg, req)
		server.Close()
		if kind == "valid" {
			if e != nil {
				t.Fatal(e)
			}
		} else if e == nil || strings.Contains(e.Error(), "private-input") {
			t.Fatal("changed claim accepted or exposed")
		}
	}
}

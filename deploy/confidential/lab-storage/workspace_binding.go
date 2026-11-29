// SPDX-License-Identifier: Apache-2.0
package wrapper

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	authentication "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// WorkspaceBinding is public, administrator-approved input. It is not a claim
// of attestation. The enrolled launch policy must bind its complete value.
// The existing lab inventory remains separate from this single workspace.
type WorkspaceBinding struct {
	SchemaVersion         int      `json:"schemaVersion"`
	Registration          string   `json:"registration"`
	Namespace             string   `json:"namespace"`
	NamespaceUID          string   `json:"namespaceUID"`
	ServiceAccount        string   `json:"serviceAccount"`
	ServiceAccountUID     string   `json:"serviceAccountUID"`
	TransportNamespace    string   `json:"transportNamespace"`
	TransportNamespaceUID string   `json:"transportNamespaceUID"`
	APIServer             string   `json:"apiServer"`
	APICA_SHA256          string   `json:"apiCASHA256"`
	Claims                []string `json:"claims"`
}

var workspaceRejected = errors.New("ConfidentialStorageBindingRejected")
var workspaceUnavailable = errors.New("ConfidentialStorageIdentityUnavailable")
var workspaceDNS = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func ParseWorkspaceBinding(raw string) (*WorkspaceBinding, error) {
	var row map[string]json.RawMessage
	fields := []string{"schemaVersion", "registration", "namespace", "namespaceUID", "serviceAccount", "serviceAccountUID", "transportNamespace", "transportNamespaceUID", "apiServer", "apiCASHA256", "claims"}
	if len(raw) == 0 || len(raw) > 16384 || json.Unmarshal([]byte(raw), &row) != nil || len(row) != len(fields) {
		return nil, workspaceRejected
	}
	for _, field := range fields {
		if value, ok := row[field]; !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return nil, workspaceRejected
		}
	}
	var b WorkspaceBinding
	if labPlanJSON([]byte(raw), &b) != nil || b.SchemaVersion != 1 ||
		!regexp.MustCompile(`^[a-f0-9]{16}$`).MatchString(b.Registration) ||
		!workspaceDNS.MatchString(b.Namespace) || !workspaceDNS.MatchString(b.ServiceAccount) ||
		!regexp.MustCompile(`^saw-ppvc-[a-f0-9]{16}$`).MatchString(b.TransportNamespace) ||
		b.Namespace == b.TransportNamespace || strings.HasPrefix(b.Namespace, "saw-ppvc-probe-") ||
		!labUUID.MatchString(b.NamespaceUID) || !labUUID.MatchString(b.ServiceAccountUID) ||
		!labUUID.MatchString(b.TransportNamespaceUID) || b.NamespaceUID == b.TransportNamespaceUID ||
		b.ServiceAccountUID == b.NamespaceUID || b.ServiceAccountUID == b.TransportNamespaceUID ||
		!regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(b.APICA_SHA256) || len(b.Claims) != 3 {
		return nil, workspaceRejected
	}
	u, e := url.Parse(b.APIServer)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.String() != b.APIServer || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.ForceQuery ||
		strings.ContainsAny(b.APIServer, "\r\n\t ") {
		return nil, workspaceRejected
	}
	seen := map[string]bool{}
	for _, claim := range b.Claims {
		if !workspaceDNS.MatchString(claim) || seen[claim] {
			return nil, workspaceRejected
		}
		seen[claim] = true
	}
	return &b, nil
}

// PinnedAPI checks the TLS trust bytes before sending a token. It returns a
// copy so later CA-file changes cannot alter this client's trust anchors.
func (b *WorkspaceBinding) PinnedAPI(cfg *rest.Config) (*rest.Config, error) {
	if cfg == nil || cfg.Host != b.APIServer || cfg.Insecure || cfg.ServerName != "" ||
		cfg.ExecProvider != nil || cfg.AuthProvider != nil || cfg.Username != "" || cfg.Password != "" ||
		len(cfg.CertData) != 0 || cfg.CertFile != "" || len(cfg.KeyData) != 0 || cfg.KeyFile != "" ||
		cfg.Transport != nil || cfg.WrapTransport != nil {
		return nil, workspaceRejected
	}
	ca := cfg.CAData
	if len(ca) == 0 && cfg.CAFile != "" {
		var e error
		ca, e = os.ReadFile(cfg.CAFile)
		if e != nil {
			return nil, workspaceUnavailable
		}
	}
	if len(ca) == 0 || len(ca) > 1024*1024 {
		return nil, workspaceRejected
	}
	sum := sha256.Sum256(ca)
	if hex.EncodeToString(sum[:]) != b.APICA_SHA256 {
		return nil, workspaceRejected
	}
	result := rest.CopyConfig(cfg)
	result.CAData, result.CAFile = append([]byte(nil), ca...), ""
	result.Timeout = 10 * time.Second
	return result, nil
}

// VerifyObjects is for the host administrator/controller. Guests do not get
// Namespace or ServiceAccount read permissions. A recreated namespace receives
// a new ServiceAccount UID, which the guest also verifies through the API.
func (b *WorkspaceBinding) VerifyObjects(ctx context.Context, cfg *rest.Config) error {
	pinned, e := b.PinnedAPI(cfg)
	if e != nil {
		return e
	}
	client, e := kubernetes.NewForConfig(pinned)
	if e != nil {
		return workspaceUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for name, uid := range map[string]string{b.Namespace: b.NamespaceUID, b.TransportNamespace: b.TransportNamespaceUID} {
		object, err := client.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return workspaceUnavailable
		}
		if string(object.UID) != uid || object.DeletionTimestamp != nil {
			return workspaceRejected
		}
	}
	account, e := client.CoreV1().ServiceAccounts(b.Namespace).Get(ctx, b.ServiceAccount, metav1.GetOptions{})
	if e != nil {
		return workspaceUnavailable
	}
	if string(account.UID) != b.ServiceAccountUID || account.DeletionTimestamp != nil {
		return workspaceRejected
	}
	return nil
}

// VerifyGuest rejects unbound, foreign and replaced Pod tokens. Public downward
// API strings alone do not establish identity. No token or response is logged.
func (b *WorkspaceBinding) VerifyGuest(ctx context.Context, cfg *rest.Config, name, uid string) error {
	if !workspaceDNS.MatchString(name) || !labUUID.MatchString(uid) {
		return workspaceRejected
	}
	pinned, e := b.PinnedAPI(cfg)
	if e != nil {
		return e
	}
	client, e := kubernetes.NewForConfig(pinned)
	if e != nil {
		return workspaceUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	review, e := client.AuthenticationV1().SelfSubjectReviews().Create(ctx, &authentication.SelfSubjectReview{}, metav1.CreateOptions{})
	if e != nil {
		return workspaceUnavailable
	}
	user := review.Status.UserInfo
	if user.Username != "system:serviceaccount:"+b.Namespace+":"+b.ServiceAccount || user.UID != b.ServiceAccountUID ||
		len(user.Extra["authentication.kubernetes.io/pod-name"]) != 1 || user.Extra["authentication.kubernetes.io/pod-name"][0] != name ||
		len(user.Extra["authentication.kubernetes.io/pod-uid"]) != 1 || user.Extra["authentication.kubernetes.io/pod-uid"][0] != uid {
		return workspaceRejected
	}
	return nil
}

func (b *WorkspaceBinding) ClaimAllowed(control string, req *csi.CreateVolumeRequest) error {
	if control != b.TransportNamespace || req == nil || req.Parameters["peerpod"] != "true" ||
		req.Parameters["csi.storage.k8s.io/pvc/namespace"] != b.Namespace || labNoRequestSecrets(req.Secrets) != nil {
		return workspaceRejected
	}
	for _, name := range b.Claims {
		if req.Parameters["csi.storage.k8s.io/pvc/name"] == name {
			return nil
		}
	}
	return workspaceRejected
}

// VerifyClaim binds the provisioner's request name to the current PVC UID.
// A replacement claim cannot reuse an in-flight request for its old identity.
func (b *WorkspaceBinding) VerifyClaim(ctx context.Context, cfg *rest.Config, req *csi.CreateVolumeRequest) error {
	if b.ClaimAllowed(b.TransportNamespace, req) != nil {
		return workspaceRejected
	}
	pinned, e := b.PinnedAPI(cfg)
	if e != nil {
		return e
	}
	client, e := kubernetes.NewForConfig(pinned)
	if e != nil {
		return workspaceUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	claim, e := client.CoreV1().PersistentVolumeClaims(b.Namespace).Get(ctx, req.Parameters["csi.storage.k8s.io/pvc/name"], metav1.GetOptions{})
	if e != nil {
		return workspaceUnavailable
	}
	if !labUUID.MatchString(string(claim.UID)) || claim.DeletionTimestamp != nil || req.Name != "pvc-"+string(claim.UID) ||
		claim.Spec.StorageClassName == nil || *claim.Spec.StorageClassName != b.TransportNamespace ||
		(claim.Spec.VolumeName != "" && claim.Spec.VolumeName != req.Name) ||
		(claim.Spec.VolumeMode != nil && string(*claim.Spec.VolumeMode) != "Filesystem") ||
		len(claim.Spec.AccessModes) != 1 || string(claim.Spec.AccessModes[0]) != "ReadWriteOnce" {
		return workspaceRejected
	}
	return nil
}

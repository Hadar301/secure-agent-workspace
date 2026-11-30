package browserproof

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/validatedpatterns-sandbox/secure-agent-workspace/credential-proxy/internal/cdh"
)

func binding() Binding {
	return Binding{1, "alice", "11111111-1111-4111-8111-111111111111", "0123456789abcdef", "default/notebook", "default/saw-alice-0123456789abcdef/browser-proof"}
}
func publicConfig() []byte {
	return []byte(`{"gateway":{"auth":{"mode":"trusted-proxy","trustedProxy":{"userHeader":"x-saw-relay-identity","allowUsers":["11111111-1111-4111-8111-111111111111"]}}},"models":{}}`)
}

func TestClosedPublicBinding(t *testing.T) {
	raw, _ := json.Marshal(binding())
	if _, err := Parse(string(raw)); err != nil {
		t.Fatal("valid binding rejected")
	}
	for _, field := range []string{"owner", "subject", "registration", "slot", "resource"} {
		var fields map[string]any
		json.Unmarshal(raw, &fields)
		fields[field] = "PRIVATE_INPUT"
		changed, _ := json.Marshal(fields)
		if _, err := Parse(string(changed)); err == nil || strings.Contains(err.Error(), "PRIVATE_INPUT") {
			t.Fatal("invalid binding accepted or unsafe error")
		}
	}
	for _, raw := range []string{`null`, `[]`, string(raw) + `{}`, strings.TrimSuffix(string(raw), "}") + `,"owner":"bob"}`, strings.TrimSuffix(string(raw), "}") + `,"apiKey":"PRIVATE_INPUT"}`, strings.Replace(string(raw), `"schemaVersion":1`, `"schemaVersion":true`, 1)} {
		if _, err := Parse(raw); err == nil || strings.Contains(err.Error(), "PRIVATE_INPUT") {
			t.Fatal("nonclosed binding accepted")
		}
	}
	for _, resource := range []string{"default/saw-alice-0123456789abcdef/inference", "default/saw-bob-0123456789abcdef/browser-proof", "default/saw-alice-fedcba9876543210/browser-proof", "https://example.test/browser-proof"} {
		b := binding()
		b.Resource = resource
		if b.Validate() == nil {
			t.Fatal("foreign resource accepted")
		}
	}
}

func TestOnlyMemoryConfigurationReceivesProof(t *testing.T) {
	proof := strings.Repeat("a", 64)
	raw := publicConfig()
	before := string(raw)
	value, err := Configuration(raw, binding(), proof)
	if err != nil || !strings.Contains(string(value), binding().Subject+"."+proof) {
		t.Fatal("private configuration failed")
	}
	if string(raw) != before || strings.Contains(string(raw), proof) {
		t.Fatal("public configuration changed")
	}
	for _, raw := range [][]byte{[]byte(`null`), []byte(`{}`), []byte(`PRIVATE_INPUT`), []byte(strings.Replace(before, binding().Subject, "other", 1)), []byte(strings.Replace(before, "trusted-proxy", "token", 1))} {
		if _, err := Configuration(raw, binding(), proof); err == nil || strings.Contains(err.Error(), proof) || strings.Contains(err.Error(), "PRIVATE_INPUT") {
			t.Fatal("invalid config or unsafe error")
		}
	}
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func fixtureClient(status int, body string, calls *int) *cdh.Client {
	return &cdh.Client{HTTP: &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		*calls++
		if r.URL.String() != "http://127.0.0.1:8006/cdh/resource/"+binding().Resource {
			panic("unexpected resource endpoint")
		}
		if deadline, ok := r.Context().Deadline(); !ok || time.Until(deadline) > 300*time.Second {
			panic("unbounded fetch")
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})}}
}
func TestLocalReleaseIsBoundedAndSafe(t *testing.T) {
	proof := strings.Repeat("b", 64)
	calls := 0
	value, err := fetchProof(context.Background(), binding(), fixtureClient(200, `{"relay-proof":"`+proof+`"}`, &calls))
	if err != nil || value != proof || calls != 1 {
		t.Fatal("valid local release failed")
	}
	for _, tc := range []struct {
		status     int
		body, want string
	}{
		{403, "PRIVATE_INPUT", "CredentialReleaseDenied"},
		{200, `{"api_key":"PRIVATE_INPUT"}`, "BrowserProofMaterialRejected"},
		{200, `{"relay-proof":"PRIVATE_INPUT"}`, "BrowserProofMaterialRejected"},
		{200, `{"relay-proof":"` + proof + `","extra":"PRIVATE_INPUT"}`, "BrowserProofMaterialRejected"},
	} {
		_, err := fetchProof(context.Background(), binding(), fixtureClient(tc.status, tc.body, &calls))
		if err == nil || err.Error() != tc.want || strings.Contains(err.Error(), "PRIVATE_INPUT") {
			t.Fatal("unsafe release failure")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	if _, err := fetchProof(ctx, binding(), fixtureClient(503, "PRIVATE_INPUT", &calls)); err == nil || err.Error() != "CredentialFetchUnavailable" {
		t.Fatal("deadline not enforced")
	}
	b := binding()
	b.Resource = "default/saw-alice-0123456789abcdef/inference"
	before := calls
	if _, err := fetchProof(context.Background(), b, fixtureClient(200, `{}`, &calls)); err == nil || calls != before {
		t.Fatal("provider resource reached CDH")
	}
}

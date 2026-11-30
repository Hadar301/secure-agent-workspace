//go:build linux

package browserproof

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type lockedOutput struct {
	sync.Mutex
	bytes.Buffer
}

func (b *lockedOutput) Write(p []byte) (int, error) {
	b.Lock()
	defer b.Unlock()
	return b.Buffer.Write(p)
}
func (b *lockedOutput) snapshot() []byte { b.Lock(); defer b.Unlock(); return bytes.Clone(b.Bytes()) }

// Explicitly opt in inside the pinned notebook image. No CDH, Trustee, model
// endpoint or provider credential is used by this process compatibility test.
func TestPinnedOpenClawMemoryConfiguration(t *testing.T) {
	if os.Getenv("SAW_OPENCLAW_MEMORY_TEST") != "1" {
		t.Skip("requires the pinned notebook image")
	}
	executable, err := exec.LookPath("openclaw")
	if err != nil {
		t.Fatal("notebook launcher missing")
	}
	root := t.TempDir()
	for _, name := range []string{"home", "state", "cache", "tmp"} {
		if err = os.Mkdir(filepath.Join(root, name), 0700); err != nil {
			t.Fatal("test directory unavailable")
		}
	}
	t.Setenv("HOME", filepath.Join(root, "home"))
	t.Setenv("OPENCLAW_HOME", filepath.Join(root, "home"))
	t.Setenv("OPENCLAW_STATE_DIR", filepath.Join(root, "state"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(root, "cache"))
	t.Setenv("TMPDIR", filepath.Join(root, "tmp"))
	config := map[string]any{"gateway": map[string]any{
		"mode": "local", "bind": "loopback", "port": 18789,
		"trustedProxies": []string{"127.0.0.1/32", "::1/128"},
		"auth": map[string]any{"mode": "trusted-proxy", "trustedProxy": map[string]any{
			"userHeader": "x-saw-relay-identity", "allowUsers": []string{binding().Subject}, "allowLoopback": true}}},
		"agents": map[string]any{"defaults": map[string]any{"workspace": filepath.Join(root, "project")}}}
	raw, _ := json.Marshal(config)
	proof := strings.Repeat("b", 64)
	private, err := Configuration(raw, binding(), proof)
	if err != nil {
		t.Fatal("configuration preparation failed")
	}
	file, err := memoryFile(private)
	if err != nil {
		t.Fatal("memory file unavailable")
	}
	defer file.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	command := memoryCommand(ctx, executable, []string{"gateway", "run", "--bind", "loopback", "--port", "18789"}, file)
	var releases atomic.Int32
	if os.Getenv("SAW_OPENCLAW_HELPER_TEST") == "1" {
		publicPath := filepath.Join(root, "public-config.json")
		if err = os.WriteFile(publicPath, raw, 0600); err != nil {
			t.Fatal("public configuration unavailable")
		}
		listener, listenErr := net.Listen("tcp", "127.0.0.1:8006")
		if listenErr != nil {
			t.Fatal("synthetic local CDH unavailable")
		}
		server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.URL.Path != "/cdh/resource/"+binding().Resource || r.URL.RawQuery != "" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			releases.Add(1)
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]string{"relay-proof": proof})
		})}
		go server.Serve(listener)
		defer server.Close()
		t.Setenv("NODE_OPTIONS", "")
		encoded, _ := json.Marshal(binding())
		command = exec.CommandContext(ctx, "/usr/local/bin/saw-credential-proxy", "browser-proof-exec",
			"--binding-json", string(encoded), "--public-config", publicPath, "--",
			"openclaw", "gateway", "run", "--bind", "loopback", "--port", "18789")
	}
	var output lockedOutput
	command.Stdout = &output
	command.Stderr = &output
	if err = command.Start(); err != nil {
		t.Fatal("gateway process did not start")
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	client := &http.Client{Timeout: time.Second}
	ready := false
	exited := false
	deadline := time.NewTimer(100 * time.Second)
	defer deadline.Stop()
wait:
	for {
		select {
		case <-done:
			exited = true
			break wait
		case <-deadline.C:
			break wait
		case <-ctx.Done():
			break wait
		case <-time.After(500 * time.Millisecond):
			response, requestErr := client.Get("http://127.0.0.1:18789/healthz")
			if requestErr == nil {
				response.Body.Close()
				if response.StatusCode == 200 {
					ready = true
					break wait
				}
			}
		}
	}
	if !exited {
		command.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			cancel()
			<-done
		}
	}
	if bytes.Contains(output.snapshot(), []byte(proof)) {
		t.Fatal("private configuration appeared in logs")
	}
	leaked := false
	walkErr := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type().IsRegular() {
			data, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			if bytes.Contains(data, []byte(proof)) {
				leaked = true
			}
		}
		return nil
	})
	if walkErr != nil || leaked {
		t.Fatal("private configuration persisted outside sealed memory")
	}
	if !ready {
		t.Fatal("pinned gateway did not reach readiness with memory configuration")
	}
	if os.Getenv("SAW_OPENCLAW_HELPER_TEST") == "1" && releases.Load() != 1 {
		t.Fatal("unexpected browser resource release count")
	}
}

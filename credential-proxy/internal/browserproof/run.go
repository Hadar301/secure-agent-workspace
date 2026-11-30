package browserproof

import (
	"context"
	_ "embed"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/validatedpatterns-sandbox/secure-agent-workspace/credential-proxy/internal/cdh"
)

//go:embed loader.mjs
var loader []byte

func Run(ctx context.Context, b Binding, path string, args []string, client *cdh.Client) error {
	if b.Validate() != nil {
		return errors.New("BrowserProofBindingRejected")
	}
	if !reflect.DeepEqual(args, []string{"openclaw", "gateway", "run", "--bind", "loopback", "--port", "18789"}) ||
		os.Getenv("NODE_OPTIONS") != "" || !filepath.IsAbs(path) {
		return errors.New("BrowserProofCommandRejected")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1024*1024 {
		return errors.New("BrowserProofConfigurationRejected")
	}
	input, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return errors.New("BrowserProofConfigurationRejected")
	}
	opened, statErr := input.Stat()
	if statErr != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
		input.Close()
		return errors.New("BrowserProofConfigurationRejected")
	}
	raw, err := io.ReadAll(io.LimitReader(input, 1024*1024+1))
	input.Close()
	if err != nil || len(raw) > 1024*1024 {
		return errors.New("BrowserProofConfigurationRejected")
	}
	if _, err = Configuration(raw, b, strings.Repeat("0", 64)); err != nil {
		return err
	}
	executable, err := exec.LookPath("openclaw")
	if err != nil || (executable != "/usr/bin/openclaw" && executable != "/usr/local/bin/openclaw" && executable != "/usr/local/sbin/openclaw") {
		return errors.New("BrowserProofCommandRejected")
	}
	proof, err := fetchProof(ctx, b, client)
	if err != nil {
		return err
	}
	data, err := Configuration(raw, b, proof)
	if err != nil {
		return err
	}
	defer clear(data)
	file, err := memoryFile(data)
	if err != nil {
		return err
	}
	defer file.Close()
	command := memoryCommand(ctx, executable, args[1:], file)
	command.Stdin = os.Stdin
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	if err = command.Run(); err != nil && ctx.Err() == nil {
		return errors.New("BrowserProofProcessFailed")
	}
	return nil
}

func memoryCommand(ctx context.Context, executable string, args []string, file *os.File) *exec.Cmd {
	command := exec.CommandContext(ctx, executable, args...)
	for _, value := range os.Environ() {
		if strings.HasPrefix(value, "NODE_OPTIONS=") || strings.HasPrefix(value, "SAW_BROWSER_CONFIG_FD=") || strings.HasPrefix(value, "OPENCLAW_CONFIG_PATH=") || strings.HasPrefix(value, "NODE_DISABLE_COMPILE_CACHE=") || strings.HasPrefix(value, "NODE_COMPILE_CACHE=") {
			continue
		}
		command.Env = append(command.Env, value)
	}
	command.Env = append(command.Env, "NODE_OPTIONS=--import=data:text/javascript;base64,"+base64.StdEncoding.EncodeToString(loader),
		"SAW_BROWSER_CONFIG_FD=3", "OPENCLAW_CONFIG_PATH=/proc/self/fd/3", "NODE_DISABLE_COMPILE_CACHE=1")
	command.ExtraFiles = []*os.File{file}
	return command
}

func fetchProof(ctx context.Context, b Binding, client *cdh.Client) (string, error) {
	if b.Validate() != nil {
		return "", errors.New("BrowserProofBindingRejected")
	}
	if client == nil || client.HTTP == nil {
		return "", errors.New("CredentialFetchUnavailable")
	}
	fetchCtx, cancel := context.WithTimeout(ctx, 300*time.Second)
	defer cancel()
	fields, err := client.FetchAll(fetchCtx, map[string]string{"browser-proof": b.Resource})
	if err != nil {
		return "", err
	}
	proof := fields["browser-proof"]["relay-proof"]
	if len(fields["browser-proof"]) != 1 || !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(proof) {
		return "", errors.New("BrowserProofMaterialRejected")
	}
	return proof, nil
}

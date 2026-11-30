//go:build linux

package browserproof

import (
	"encoding/base64"
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestMemoryFileIsSealedAndCloseOnExec(t *testing.T) {
	file, err := memoryFile([]byte("synthetic-configuration"))
	if err != nil {
		t.Fatal("memory file unavailable")
	}
	defer file.Close()
	flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatal("descriptor can leak across exec")
	}
	seals, err := unix.FcntlInt(file.Fd(), unix.F_GET_SEALS, 0)
	want := unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL
	if err != nil || seals&want != want {
		t.Fatal("configuration is not sealed")
	}
	if _, err := file.WriteAt([]byte("x"), 0); err == nil {
		t.Fatal("sealed content changed")
	}
	if err := file.Truncate(0); err == nil {
		t.Fatal("sealed content truncated")
	}
}

func TestNodeLoaderClosesPrivateDescriptorForChildren(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is required for Linux descriptor integration")
	}
	file, err := memoryFile([]byte(`{"synthetic":true}`))
	if err != nil {
		t.Fatal("memory file unavailable")
	}
	defer file.Close()
	script := `
const fs = require('node:fs');
const cp = require('node:child_process');
const config = process.env.OPENCLAW_CONFIG_PATH;
if (!/^\/proc\/self\/fd\/\d+$/.test(config)) throw Error('config path rejected');
if (!JSON.parse(fs.readFileSync(config)).synthetic) throw Error('config missing');
if (process.env.NODE_OPTIONS || process.env.SAW_BROWSER_CONFIG_FD) throw Error('preload inherited');
try { fs.writeFileSync(config,'changed'); throw Error('config writable'); }
catch (error) { if (error.code !== 'EPERM' && error.code !== 'EACCES') throw Error('config seal missing'); }
const childScript = [
 "const fs=require('node:fs');",
 "if(process.env.NODE_OPTIONS || process.env.SAW_BROWSER_CONFIG_FD) process.exit(31);",
 "for(const name of fs.readdirSync('/proc/self/fd')) {",
 "let target; try { target=fs.readlinkSync('/proc/self/fd/'+name); } catch { continue; }",
 "if(target.includes('memfd:saw-browser-config')) process.exit(32); }"
].join('\n');
const child = cp.spawnSync(process.execPath,['-e', childScript],{env:process.env,encoding:'utf8'});
if(child.status!==0 || child.stdout || child.stderr) throw Error('child inherited private config');
`
	command := exec.Command(node, "--import=data:text/javascript;base64,"+base64.StdEncoding.EncodeToString(loader), "-e", script)
	command.Env = []string{"SAW_BROWSER_CONFIG_FD=3", "PATH=" + os.Getenv("PATH")}
	command.ExtraFiles = []*os.File{file}
	output, err := command.CombinedOutput()
	if err != nil || len(strings.TrimSpace(string(output))) != 0 {
		t.Fatal("Linux Node descriptor isolation failed")
	}
}

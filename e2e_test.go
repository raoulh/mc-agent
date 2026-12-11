//go:build e2e

package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/raoulh/mc-agent/internal/keyfile"
	"github.com/raoulh/mc-agent/internal/moolticute/mctest"
	"github.com/raoulh/mc-agent/internal/store"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// start runs a background process and stops it by its own PID at cleanup.
func start(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
}

// e2eEnv is the environment of the OpenSSH tools: it never carries the
// SSH_AUTH_SOCK of the user's session.
func e2eEnv(sock string) []string {
	var env []string
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "SSH_AUTH_SOCK=") && !strings.HasPrefix(v, "SSH_AGENT_PID=") {
			env = append(env, v)
		}
	}
	return append(env, "SSH_AUTH_SOCK="+sock)
}

func sshTool(t *testing.T, env []string, stdin string, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Env = env
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

// socketDir returns a directory for a unix socket, whose path is limited to
// ~104 bytes: t.TempDir() and a long TMPDIR are often too deep.
func socketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "mce2e")
	if err == nil && len(dir) > 64 {
		_ = os.RemoveAll(dir)
		dir, err = os.MkdirTemp("/tmp", "mce2e")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// startAgent runs mc-agent on its own socket, talking to srv.
func startAgent(t *testing.T, srv *mctest.Server) (sock string, stderr *lockedBuffer) {
	t.Helper()
	return startAgentWith(t, srv)
}

// startAgentWith is startAgent with more global options (-d 1s...).
func startAgentWith(t *testing.T, srv *mctest.Server, opts ...string) (sock string, stderr *lockedBuffer) {
	t.Helper()
	sock = filepath.Join(socketDir(t), "agent.sock")
	stderr = &lockedBuffer{}
	args := append([]string{"-m", srv.URL(), "--address=" + sock, "--no-fork"}, opts...)
	cmd := exec.Command(binPath, args...)
	cmd.Stderr = stderr
	start(t, cmd)
	waitFor(t, "the agent socket", func() bool {
		c, err := net.Dial("unix", sock)
		if err == nil {
			_ = c.Close()
		}
		return err == nil
	})
	return sock, stderr
}

func TestE2EPostQuantumKey(t *testing.T) {
	out, err := exec.Command("ssh", "-Q", "key").Output()
	if err != nil || !strings.Contains(string(out), ssh.KeyAlgoMLDSA44Ed25519+"\n") {
		t.Skip("this OpenSSH does not support " + ssh.KeyAlgoMLDSA44Ed25519)
	}

	dir := t.TempDir()

	// ssh-add refuses a private key readable by others; git does not keep the mode.
	keyData, err := os.ReadFile(pqKey)
	if err != nil {
		t.Fatal(err)
	}
	pubData, err := os.ReadFile(pqKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "id_pq")
	pubOnly := filepath.Join(dir, "pub", "id_pq.pub")
	if err := os.MkdirAll(filepath.Dir(pubOnly), 0o700); err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string][]byte{keyPath: keyData, keyPath + ".pub": pubData, pubOnly: pubData} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(pubData)
	if err != nil {
		t.Fatal(err)
	}

	srv := mctest.New(t)
	sock, agentErr := startAgent(t, srv)
	env := e2eEnv(sock)

	sshTool(t, env, "", "ssh-add", keyPath)
	priv, _, err := keyfile.Load(pqKey)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := store.MarshalKey(priv, "pq test")
	if err != nil {
		t.Fatal(err)
	}
	want, err := store.EncodeNode([][]byte{blob})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := srv.Node(store.Service); got != want {
		t.Error("the key stored on the device is not the key added")
	}
	if !strings.Contains(agentErr.String(), store.PostQuantumWarning) {
		t.Errorf("no post-quantum warning on the agent stderr: %q", agentErr.String())
	}

	list := sshTool(t, env, "", "ssh-add", "-l")
	if !strings.Contains(list, ssh.FingerprintSHA256(pub)) || !strings.Contains(list, "MLDSA44-ED25519") {
		t.Errorf("ssh-add -l: %q", list)
	}

	// -U makes ssh-keygen sign with the agent; the private key is not next to pubOnly anyway.
	data := filepath.Join(dir, "data")
	if err := os.WriteFile(data, []byte("signed by the agent\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sshTool(t, env, "", "ssh-keygen", "-Y", "sign", "-U", "-f", pubOnly, "-n", "file", data)
	signers := filepath.Join(dir, "allowed_signers")
	line := "e2e@test " + strings.Join(strings.Fields(string(pubData))[:2], " ") + "\n"
	if err := os.WriteFile(signers, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	sshTool(t, env, "signed by the agent\n", "ssh-keygen", "-Y", "verify", "-f", signers, "-I", "e2e@test", "-n", "file", "-s", data+".sig")

	sshLogin(t, dir, sock, pubOnly, pubData)

	// A new agent process reads the key back from the device.
	sock2, _ := startAgent(t, srv)
	if list := sshTool(t, e2eEnv(sock2), "", "ssh-add", "-l"); !strings.Contains(list, ssh.FingerprintSHA256(pub)) {
		t.Errorf("key not reloaded from the device: %q", list)
	}
}

// sshLogin authenticates to a throw-away sshd running as the current user.
func sshLogin(t *testing.T, dir, sock, pubOnly string, pubData []byte) {
	t.Helper()
	log, ok := sshdLogin(t, dir, sock, pubOnly, pubData, "")
	if !ok {
		return
	}
	pub, _, _, _, _ := ssh.ParseAuthorizedKey(pubData)
	if !strings.Contains(log, "Accepted publickey") || !strings.Contains(log, ssh.FingerprintSHA256(pub)) {
		t.Errorf("sshd did not accept the post-quantum key:\n%s", log)
	}
}

// sshdLogin starts an sshd with extraConf added to its configuration and
// logs in with the key of the agent that pubOnly designates. It returns the
// sshd log, and false when this machine has no sshd.
func sshdLogin(t *testing.T, dir, sock, pubOnly string, authorized []byte, extraConf string, sshOpts ...string) (string, bool) {
	t.Helper()
	sshd := "/usr/sbin/sshd"
	if _, err := os.Stat(sshd); err != nil {
		t.Log("no sshd: login not tested")
		return "", false
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()

	// Several logins may share dir: each sshd gets its own files.
	dir, err = os.MkdirTemp(dir, "sshd")
	if err != nil {
		t.Fatal(err)
	}
	hostKey := filepath.Join(dir, "hostkey")
	env := e2eEnv(sock)
	sshTool(t, env, "", "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hostKey)
	authKeys := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(authKeys, authorized, 0o600); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "sshd_config")
	conf := fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s\nPidFile %s\nAuthorizedKeysFile %s\nStrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n%s",
		port, hostKey, filepath.Join(dir, "sshd.pid"), authKeys, extraConf)
	if err := os.WriteFile(config, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	sshdLog := &lockedBuffer{}
	cmd := exec.Command(sshd, "-D", "-e", "-f", config)
	cmd.Stdout, cmd.Stderr = sshdLog, sshdLog
	start(t, cmd)
	waitFor(t, "sshd", func() bool {
		c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
		if err == nil {
			_ = c.Close()
		}
		return err == nil
	})

	args := append([]string{"-F", "/dev/null", "-o", "IdentityAgent=" + sock,
		"-o", "IdentitiesOnly=yes", "-i", pubOnly, "-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null"}, sshOpts...)
	args = append(args, "-p", strconv.Itoa(port), "127.0.0.1", "true")
	login := exec.Command("ssh", args...)
	login.Env = env
	if out, err := login.CombinedOutput(); err != nil {
		t.Fatalf("ssh login with the agent: %v\n%s\nsshd:\n%s", err, out, sshdLog.String())
	}
	return sshdLog.String(), true
}

// A Mini cannot prove its node is missing: ssh-add must not risk erasing
// the keys it may hold.
func TestE2EAddOnAmbiguousDevice(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "id_ed25519")
	keyData, err := os.ReadFile(ed25519Key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyData, 0o600); err != nil {
		t.Fatal(err)
	}
	srv := mctest.New(t)
	srv.SetHardware("mini")
	sock, agentErr := startAgent(t, srv)

	cmd := exec.Command("ssh-add", keyPath)
	cmd.Env = e2eEnv(sock)
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("ssh-add accepted the key: %s", out)
	}
	if n := len(srv.Received()); n != 0 {
		t.Errorf("device written %d times", n)
	}
	waitFor(t, "the agent warning", func() bool { return strings.Contains(agentErr.String(), "mc-agent add --init") })
}

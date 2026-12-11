//go:build windows

package winpipe

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/raoulh/mc-agent/internal/mcagent"
	"github.com/raoulh/mc-agent/internal/moolticute"
	"github.com/raoulh/mc-agent/internal/moolticute/mctest"
	"github.com/raoulh/mc-agent/internal/store"
)

const nodeDir = "../store/testdata/legacy/node_data/"

func testPipeName(t *testing.T) string {
	n := strings.NewReplacer("/", "-", " ", "-").Replace(t.Name())
	return fmt.Sprintf(`%smc-agent-test-%d-%s`, prefix, os.Getpid(), n)
}

// serveDevice serves on a fresh pipe an agent backed by a fake Moolticute
// holding fixture, and returns the pipe path.
func serveDevice(t *testing.T, fixture string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(nodeDir, fixture))
	if err != nil {
		t.Fatal(err)
	}
	mc := mctest.New(t)
	mc.SetNode(store.Service, strings.TrimSpace(string(data)))
	a := mcagent.New(&moolticute.Client{URL: mc.URL()}, time.Hour)
	t.Cleanup(a.Close)

	name := testPipeName(t)
	l, err := Listen(name)
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(l, a)
	done := make(chan error, 1)
	go func() { done <- s.serve() }()
	t.Cleanup(func() {
		if err := s.close(); err != nil {
			t.Error(err)
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return name
}

func dial(t *testing.T, name string) net.Conn {
	t.Helper()
	d := 5 * time.Second
	c, err := winio.DialPipe(name, &d)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestPipeListAndSign(t *testing.T) {
	name := serveDevice(t, "ed25519.b64")
	client := agent.NewClient(dial(t, name))
	keys, err := client.List()
	if err != nil || len(keys) == 0 {
		t.Fatalf("List = %v, %v", keys, err)
	}
	data := []byte("signed over the named pipe")
	sig, err := client.Sign(keys[0], data)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.ParsePublicKey(keys[0].Blob)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(data, sig); err != nil {
		t.Fatal(err)
	}

	// A second client is served while the first stays connected.
	if keys2, err := agent.NewClient(dial(t, name)).List(); err != nil || len(keys2) != len(keys) {
		t.Fatalf("second client: %v, %v", keys2, err)
	}
}

func TestListenNameTaken(t *testing.T) {
	name := serveDevice(t, "empty.b64")
	_, err := Listen(name)
	if !errors.Is(err, ErrNameTaken) {
		t.Fatalf("second Listen = %v, want ErrNameTaken", err)
	}
}

// Windows OpenSSH reads SSH_AUTH_SOCK as a pipe path. The ssh-add of Git
// for Windows speaks to MSYS sockets instead: use the system one only.
func TestWindowsSSHAdd(t *testing.T) {
	sshAdd := filepath.Join(os.Getenv("SystemRoot"), "System32", "OpenSSH", "ssh-add.exe")
	if _, err := os.Stat(sshAdd); err != nil {
		t.Skipf("Windows OpenSSH not installed: %v", err)
	}
	name := serveDevice(t, "ed25519.b64")
	client := agent.NewClient(dial(t, name))
	keys, err := client.List()
	if err != nil || len(keys) == 0 {
		t.Fatalf("List = %v, %v", keys, err)
	}

	cmd := exec.Command(sshAdd, "-L") //nolint:gosec // fixed system path
	cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+name)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("ssh-add -L: %v: %s", err, stderr.String())
	}
	want := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(keys[0])))
	if !strings.Contains(string(out), want) {
		t.Fatalf("ssh-add -L output %q lacks %q", out, want)
	}
}

package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/raoulh/mc-agent/internal/moolticute"
	"github.com/raoulh/mc-agent/internal/moolticute/mctest"
	"github.com/raoulh/mc-agent/internal/store"
)

const legacyDir = "internal/store/testdata/legacy"

var binPath string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "mc-agent-bin")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	binPath = filepath.Join(dir, "mc-agent")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	build := exec.Command("go", "build", "-ldflags", "-X main.version=test", "-o", binPath, ".")
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		_ = os.RemoveAll(dir)
		fmt.Fprintln(os.Stderr, "build:", err)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// run executes the binary. Without -m it would talk to the default
// ws://localhost:30035, i.e. a real Moolticute and a real device.
func run(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	if !slices.Contains(args, "-m") {
		t.Fatalf("refusing to run mc-agent without -m: %q", args)
	}
	var o, e bytes.Buffer
	cmd := exec.Command(binPath, args...)
	cmd.Stdout, cmd.Stderr = &o, &e
	err := cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return o.String(), e.String(), code
}

func fixture(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(legacyDir, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func nodeFixture(t *testing.T, name string) string {
	return strings.TrimSpace(fixture(t, "node_data/"+name+".b64"))
}

func device(t *testing.T, node string) *mctest.Server {
	srv := mctest.New(t)
	if node != "" {
		srv.SetNode(store.Service, nodeFixture(t, node))
	}
	return srv
}

func TestCLIGoldens(t *testing.T) {
	for _, tc := range []struct {
		node, golden string
		args         []string
	}{
		{"all", "cli_list_all.json", []string{"cli", "-c", "list"}},
		{"empty", "cli_list_empty.json", []string{"cli", "-c", "list"}},
		{"all", "public_all.txt", []string{"public"}},
		{"all", "public_l_all.txt", []string{"public", "-l"}},
	} {
		t.Run(tc.golden, func(t *testing.T) {
			srv := device(t, tc.node)
			out, errOut, code := run(t, append([]string{"-m", srv.URL()}, tc.args...)...)
			if code != 0 || errOut != "" {
				t.Fatalf("exit %d, stderr %q", code, errOut)
			}
			if want := fixture(t, "golden/"+tc.golden); out != want {
				t.Errorf("stdout differs from %s:\n%s", tc.golden, out)
			}
			if got := srv.Received(); len(got) != 0 {
				t.Errorf("read-only command wrote the device: %d writes", len(got))
			}
		})
	}
}

// The CLI parser takes no negative KEYNUM, so "every private key" is only
// reachable in-process.
func TestPrivateAllGolden(t *testing.T) {
	srv := device(t, "all")
	var out bytes.Buffer
	if err := listKeysCommand(&out, io.Discard, &moolticute.Client{URL: srv.URL()}, listPrivKey, -1); err != nil {
		t.Fatal(err)
	}
	if want := fixture(t, "golden/private_all.txt"); out.String() != want {
		t.Errorf("stdout differs from private_all.txt:\n%s", out.String())
	}
}

// A BLE proves the node is missing; a Mini cannot, and the list says so.
func TestCLIListMissingNode(t *testing.T) {
	for _, tc := range []struct {
		hw   string
		warn bool
	}{{"ble", false}, {"mini", true}} {
		t.Run(tc.hw, func(t *testing.T) {
			srv := mctest.New(t)
			srv.SetHardware(tc.hw)
			out, errOut, code := run(t, "-m", srv.URL(), "cli", "-c", "list")
			if code != 0 || out != "[]\n" {
				t.Errorf("exit %d, stdout %q", code, out)
			}
			if got := strings.Contains(errOut, "Warning:"); got != tc.warn {
				t.Errorf("warning on stderr: %v, want %v (%q)", got, tc.warn, errOut)
			}
		})
	}
}

func TestCLIPrivateSelectsUsableKey(t *testing.T) {
	srv := device(t, "all")
	out, _, _ := run(t, "-m", srv.URL(), "private", "5")
	if !strings.Contains(out, "PRIVATE KEY-----") {
		t.Fatalf("no PEM output: %q", out)
	}
	out, errOut, _ := run(t, "-m", srv.URL(), "public", "7")
	if out != "" || !strings.Contains(errOut, "out of range") {
		t.Errorf("out of range index accepted: stdout %q, stderr %q", out, errOut)
	}
}

func TestCLIDeleteAll(t *testing.T) {
	srv := device(t, "all")
	_, errOut, code := run(t, "-m", srv.URL(), "delete", "--yes", "--all")
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	if got, _ := srv.Node(store.Service); got != nodeFixture(t, "empty") {
		t.Errorf("device not erased like the original code: %q", got)
	}
}

func TestCLIAddThenDelete(t *testing.T) {
	srv := device(t, "empty")
	key := filepath.Join(legacyDir, "keys", "ed25519")
	out, errOut, code := run(t, "-m", srv.URL(), "add", key)
	if code != 0 || !strings.Contains(out, "Key added successfully") {
		t.Fatalf("add: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if got, _ := srv.Node(store.Service); got != nodeFixture(t, "ed25519") {
		t.Errorf("stored node differs from the legacy encoding")
	}

	out, errOut, _ = run(t, "-m", srv.URL(), "add", key)
	if out != "" || !strings.Contains(errOut, "already in the keychain") {
		t.Errorf("duplicate add not reported on stderr: stdout %q, stderr %q", out, errOut)
	}
	if n := len(srv.Received()); n != 1 {
		t.Errorf("duplicate add wrote the device: %d writes", n)
	}

	if _, errOut, code := run(t, "-m", srv.URL(), "delete", "0"); code != 0 {
		t.Fatalf("delete: exit %d, stderr %q", code, errOut)
	}
	if got, _ := srv.Node(store.Service); got != nodeFixture(t, "empty") {
		t.Errorf("device not empty after delete: %q", got)
	}
}

// A device that cannot be read must not be overwritten by an add.
func TestCLIAddUnreadableDevice(t *testing.T) {
	srv := device(t, "all")
	srv.FailWith("device locked")
	out, _, code := run(t, "-m", srv.URL(), "add", filepath.Join(legacyDir, "keys", "ed25519"))
	if code != exitRefused || strings.Contains(out, "Key added successfully") {
		t.Errorf("add went through an unreadable device: exit %d, %q", code, out)
	}
	if slices.Contains(srv.Requests(), "set_data_node") {
		t.Errorf("device written: %q", srv.Requests())
	}
	srv.Succeed()
	if got, _ := srv.Node(store.Service); got != nodeFixture(t, "all") {
		t.Error("device content changed")
	}
}

func TestCLIJSONErrors(t *testing.T) {
	srv := device(t, "all")
	out, _, _ := run(t, "-m", srv.URL(), "cli", "-c", "delete", "--num", "42")
	if !strings.HasPrefix(out, `{"error":true,"error_message":"Failed to delete key: Error: 42 is out of range. Only 7 keys available."`) {
		t.Errorf("unexpected JSON error: %q", out)
	}
}

func TestCLIVersion(t *testing.T) {
	srv := mctest.New(t)
	for _, args := range [][]string{
		{"--version", "-m", srv.URL()},
		{"-m", srv.URL(), "--version"},
		{"-m", srv.URL(), "cli", "-c", "list", "--version"},
	} {
		out, errOut, code := run(t, args...)
		if code != 0 || out != "mc-agent test\n" || errOut != "" {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
	if n := len(srv.Requests()); n != 0 {
		t.Errorf("--version talked to Moolticute: %d requests", n)
	}
}

// Progress lines would corrupt the output of every command but cli.
func TestProgressOnlyInCLIMode(t *testing.T) {
	srv := device(t, "all")
	srv.Preamble(mctest.Progress("working"))

	out, _, code := run(t, "-m", srv.URL(), "-p", "public", "-l")
	if code != 0 || strings.Contains(out, "progress") {
		t.Errorf("public: exit %d, stdout %q", code, out)
	}
	out, _, code = run(t, "-m", srv.URL(), "-p", "cli", "-c", "list")
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if code != 0 || len(lines) < 2 || !strings.Contains(lines[0], `"progress"`) || !strings.HasPrefix(lines[len(lines)-1], `[{"PublicKey"`) {
		t.Errorf("cli: exit %d, stdout %q", code, out)
	}
}

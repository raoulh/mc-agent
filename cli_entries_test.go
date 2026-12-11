package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/raoulh/mc-agent/internal/moolticute"
	"github.com/raoulh/mc-agent/internal/moolticute/mctest"
	"github.com/raoulh/mc-agent/internal/store"
)

func blobFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(legacyDir, "blobs", name+".bin"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func encodeNode(t *testing.T, blobs ...[]byte) string {
	t.Helper()
	n, err := store.EncodeNode(blobs)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// unknownBlob is an entry of a type this version cannot read, with control
// characters in its type name.
var unknownBlob = ssh.Marshal(struct {
	Type string `sshtype:"17"`
	Rest []byte `ssh:"rest"`
}{"future\x1b[31m@example.com", []byte("opaque")})

// mixedDevice holds a readable key, an unknown entry, then another key.
func mixedDevice(t *testing.T) (*mctest.Server, [][]byte) {
	blobs := [][]byte{blobFixture(t, "rsa-2048"), unknownBlob, blobFixture(t, "ed25519")}
	srv := device(t, "")
	srv.SetNode(store.Service, encodeNode(t, blobs...))
	return srv, blobs
}

func TestCLIListKeepsDevicePositions(t *testing.T) {
	srv, _ := mixedDevice(t)
	out, errOut, code := run(t, "-m", srv.URL(), "cli", "-c", "list")
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	var keys []jsonKey
	if err := json.Unmarshal([]byte(out), &keys); err != nil || len(keys) != 3 {
		t.Fatalf("want one element per device entry: %v %q", err, out)
	}
	if !strings.HasPrefix(keys[0].PublicKey, "ssh-rsa ") || !strings.HasPrefix(keys[2].PublicKey, "ssh-ed25519 ") {
		t.Errorf("readable keys moved: %q, %q", keys[0].PublicKey, keys[2].PublicKey)
	}
	want := jsonKey{PublicKey: "future?[31m@example.com - unsupported key, kept on the device"}
	if keys[1] != want {
		t.Errorf("placeholder %+v, want %+v", keys[1], want)
	}
	// The GUI takes the first word as the type and words 3.. as the comment.
	if f := strings.Fields(keys[1].PublicKey); f[0] != "future?[31m@example.com" || strings.Join(f[2:], " ") != "unsupported key, kept on the device" {
		t.Errorf("placeholder not readable by the GUI: %q", f)
	}
	if !strings.Contains(errOut, "Warning: key #1 (future?[31m@example.com) cannot be used") {
		t.Errorf("unusable entry not reported on stderr: %q", errOut)
	}
	if strings.Contains(errOut, "\x1b") {
		t.Errorf("control character on stderr: %q", errOut)
	}
}

func TestCLIPublicKeepsDevicePositions(t *testing.T) {
	srv, _ := mixedDevice(t)
	out, errOut, code := run(t, "-m", srv.URL(), "public", "-l")
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[1], "[1]: future?[31m@example.com - unsupported key") ||
		!strings.Contains(lines[2], "ed25519 test key 2026") {
		t.Errorf("stdout %q", out)
	}
	if !strings.Contains(errOut, "key #1") {
		t.Errorf("unusable entry not reported on stderr: %q", errOut)
	}

	for _, cmd := range []string{"public", "private"} {
		out, errOut, code = run(t, "-m", srv.URL(), cmd, "1")
		if code != exitError || out != "" || !strings.Contains(errOut, "key 1 cannot be used") {
			t.Errorf("%s 1: exit %d, stdout %q, stderr %q", cmd, code, out, errOut)
		}
	}
	out, _, _ = run(t, "-m", srv.URL(), "public", "2")
	if !strings.HasPrefix(out, "ssh-ed25519 ") {
		t.Errorf("public 2: %q", out)
	}
}

// A deletion by position removes that entry and rewrites the others byte for
// byte, unreadable ones included.
func TestDeleteByDevicePosition(t *testing.T) {
	for _, tc := range []struct {
		args []string
		keep []int
	}{
		{[]string{"delete", "2"}, []int{0, 1}},
		{[]string{"delete", "1"}, []int{0, 2}},
		{[]string{"cli", "-c", "delete", "--num=2"}, []int{0, 1}},
		{[]string{"cli", "-c", "delete", "--num=1"}, []int{0, 2}},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			srv, blobs := mixedDevice(t)
			out, errOut, code := run(t, append([]string{"-m", srv.URL()}, tc.args...)...)
			if code != 0 {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
			}
			var kept [][]byte
			for _, i := range tc.keep {
				kept = append(kept, blobs[i])
			}
			if got, _ := srv.Node(store.Service); got != encodeNode(t, kept...) {
				t.Error("remaining entries not rewritten byte for byte")
			}
			if tc.args[0] == "cli" {
				var keys []jsonKey
				if err := json.Unmarshal([]byte(out), &keys); err != nil || len(keys) != 2 {
					t.Errorf("stdout %q", out)
				}
			}
		})
	}
}

func TestCLIDeleteNegative(t *testing.T) {
	srv := device(t, "all")
	out, _, code := run(t, "-m", srv.URL(), "cli", "-c", "delete", "--num=-2")
	if code != exitUsage || !strings.HasPrefix(out, `{"error":true,`) || !strings.Contains(out, "-1 deletes every key") {
		t.Errorf("exit %d, stdout %q", code, out)
	}
	if writesDevice(srv) {
		t.Fatal("device written")
	}

	out, _, code = run(t, "-m", srv.URL(), "cli", "-c", "delete", "--num=-1")
	if code != 0 || out != "[]\n" {
		t.Errorf("exit %d, stdout %q", code, out)
	}
	if got, _ := srv.Node(store.Service); got != nodeFixture(t, "empty") {
		t.Error("device not erased")
	}
}

func TestDeleteAllConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		keyNum int
		opts   func(confirm func(string) bool) delOpts
		answer bool
		asked  int
		code   int
		write  bool
	}{
		{"yes", -1, func(c func(string) bool) delOpts { return delOpts{confirm: c} }, true, 1, exitOK, true},
		{"no", -1, func(c func(string) bool) delOpts { return delOpts{confirm: c} }, false, 1, exitError, false},
		{"nobody to ask", -1, func(func(string) bool) delOpts { return delOpts{} }, true, 0, exitUsage, false},
		{"--yes asks nothing", -1, func(c func(string) bool) delOpts { return delOpts{yes: true, confirm: c} }, false, 0, exitOK, true},
		{"one key asks nothing", 0, func(c func(string) bool) delOpts { return delOpts{confirm: c} }, false, 0, exitOK, true},
		{"other negative", -2, func(c func(string) bool) delOpts { return delOpts{yes: true, confirm: c} }, true, 0, exitUsage, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := device(t, "all")
			var prompts []string
			confirm := func(p string) bool {
				prompts = append(prompts, p)
				return tc.answer
			}
			var out, errOut bytes.Buffer
			err := delKeysCommand(&out, &errOut, &moolticute.Client{URL: srv.URL()}, tc.keyNum, tc.opts(confirm))
			if len(prompts) != tc.asked {
				t.Errorf("asked %d times, want %d", len(prompts), tc.asked)
			}
			if got := exitCode(err); got != tc.code {
				t.Errorf("exit code %d, want %d (%v)", got, tc.code, err)
			}
			if got := writesDevice(srv); got != tc.write {
				t.Errorf("device written: %v, want %v", got, tc.write)
			}
			if !tc.write && out.Len() != 0 {
				t.Errorf("stdout %q", out.String())
			}
		})
	}
}

func TestCLIDeleteAllWithoutTerminal(t *testing.T) {
	srv := device(t, "all")
	for _, args := range [][]string{{"delete", "--all"}, {"delete", "--", "-1"}} {
		out, errOut, code := run(t, append([]string{"-m", srv.URL()}, args...)...)
		if code != exitUsage || out != "" || !strings.Contains(errOut, "--yes") {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
	if writesDevice(srv) {
		t.Fatal("device written without confirmation")
	}
	if _, errOut, code := run(t, "-m", srv.URL(), "delete", "--yes", "--", "-1"); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	if got, _ := srv.Node(store.Service); got != nodeFixture(t, "empty") {
		t.Error("device not erased")
	}
}

func TestSanitize(t *testing.T) {
	for in, want := range map[string]string{
		"plain comment":        "plain comment",
		"légacy clé ✓":         "légacy clé ✓",
		"a\x1b[2Jb":            "a?[2Jb",
		"tab\there\nnl\rcr":    "tab?here?nl?cr",
		"del\x7f":              "del?",
		"c1\u0085\u009b\u009f": "c1???",
		" nbsp":                " nbsp",
	} {
		if got := sanitize(in); got != want {
			t.Errorf("sanitize(%q) = %q, want %q", in, got, want)
		}
	}
}

// Human output neutralizes the comment; the JSON read by the GUI keeps it.
func TestCommentControlCharacters(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const comment = "evil\x1b]0;title\x07\u009bcomment"
	blob, err := store.MarshalKey(priv, comment)
	if err != nil {
		t.Fatal(err)
	}
	srv := device(t, "")
	srv.SetNode(store.Service, encodeNode(t, blob))

	for _, args := range [][]string{{"public"}, {"public", "-l"}, {"public", "0"}} {
		out, _, code := run(t, append([]string{"-m", srv.URL()}, args...)...)
		if code != 0 || !strings.Contains(out, "evil?]0;title??comment") || strings.ContainsAny(out, "\x1b\x07\u009b") {
			t.Errorf("%q: exit %d, stdout %q", args, code, out)
		}
	}

	out, _, _ := run(t, "-m", srv.URL(), "cli", "-c", "list")
	var keys []jsonKey
	if err := json.Unmarshal([]byte(out), &keys); err != nil || len(keys) != 1 {
		t.Fatalf("%v %q", err, out)
	}
	if !strings.HasSuffix(keys[0].PublicKey, " "+comment) {
		t.Errorf("JSON comment altered: %q", keys[0].PublicKey)
	}
}

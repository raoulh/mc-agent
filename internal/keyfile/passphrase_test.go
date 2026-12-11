package keyfile

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/raoulh/mc-agent/internal/store"
)

const passphrase = "secret"

// fakeAsk answers with the given passphrases in order and counts the prompts.
type fakeAsk struct {
	answers []string
	prompts []string
}

func (f *fakeAsk) ask(prompt string) ([]byte, error) {
	f.prompts = append(f.prompts, prompt)
	if len(f.answers) == 0 {
		return nil, errors.New("fakeAsk: unexpected prompt")
	}
	a := f.answers[0]
	f.answers = f.answers[1:]
	return []byte(a), nil
}

func keygen(t *testing.T, args ...string) string {
	t.Helper()
	bin, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not installed")
	}
	path := filepath.Join(t.TempDir(), "id")
	cmd := exec.Command(bin, append([]string{"-q", "-N", passphrase, "-a", "1", "-f", path}, args...)...) //nolint:gosec // test arguments
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	return path
}

func TestEncryptedKeys(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"openssh-ed25519", []string{"-t", "ed25519", "-C", "enc ed25519"}},
		{"openssh-rsa", []string{"-t", "rsa", "-b", "2048", "-C", "enc rsa"}},
		{"openssh-ecdsa", []string{"-t", "ecdsa", "-b", "256", "-C", "enc ecdsa"}},
		{"pem-rsa", []string{"-t", "rsa", "-b", "2048", "-m", "PEM", "-C", "enc pem"}},
		{"pem-ecdsa", []string{"-t", "ecdsa", "-b", "256", "-m", "PEM", "-C", "enc pem"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := keygen(t, tc.args...)
			f := &fakeAsk{answers: []string{passphrase}}
			priv, comment, err := LoadWith(path, f.ask)
			if err != nil {
				t.Fatal(err)
			}
			if want := tc.args[len(tc.args)-1]; comment != want {
				t.Errorf("comment %q, want %q", comment, want)
			}
			if _, err := store.MarshalKey(priv, comment); err != nil {
				t.Error(err)
			}
			if len(f.prompts) != 1 || !strings.Contains(f.prompts[0], path) {
				t.Errorf("prompts %q", f.prompts)
			}
		})
	}
}

func TestEncryptedKeyMatchesPlain(t *testing.T) {
	path := keygen(t, "-t", "ed25519", "-C", "same")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := os.ReadFile(path + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeAsk{answers: []string{passphrase}}
	priv, comment, err := ParseWith("", data, pub, f.ask)
	if err != nil {
		t.Fatal(err)
	}
	if comment != "same" {
		t.Errorf("comment %q", comment)
	}
	pubKey, err := store.PublicKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(pub), pubKey.Type()) {
		t.Errorf("public key %s does not match %s", pubKey.Type(), pub)
	}
	if !strings.Contains(f.prompts[0], "same") {
		t.Errorf("prompt %q should name the key by its .pub comment", f.prompts[0])
	}
}

func TestBadPassphraseRetries(t *testing.T) {
	for _, args := range [][]string{
		{"-t", "ed25519"},
		{"-t", "rsa", "-b", "2048", "-m", "PEM"},
	} {
		path := keygen(t, args...)
		f := &fakeAsk{answers: []string{"nope", "", passphrase}}
		if _, _, err := LoadWith(path, f.ask); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		if len(f.prompts) != 3 || !strings.HasPrefix(f.prompts[1], "Bad passphrase") {
			t.Errorf("%v: prompts %q", args, f.prompts)
		}

		f = &fakeAsk{answers: []string{"a", "b", "c", passphrase}}
		_, _, err := LoadWith(path, f.ask)
		if !errors.Is(err, ErrBadPassphrase) {
			t.Errorf("%v: err %v, want ErrBadPassphrase", args, err)
		}
		if len(f.prompts) != 3 {
			t.Errorf("%v: %d prompts, want 3", args, len(f.prompts))
		}
	}
}

func TestAskErrorStops(t *testing.T) {
	path := keygen(t, "-t", "ed25519")
	calls := 0
	_, _, err := LoadWith(path, func(string) ([]byte, error) {
		calls++
		return nil, ErrNoTerminal
	})
	if !errors.Is(err, ErrNoTerminal) || calls != 1 {
		t.Fatalf("err %v after %d calls", err, calls)
	}
}

func TestNoTerminal(t *testing.T) {
	path := keygen(t, "-t", "ed25519")
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = null.Close() }()
	saved := os.Stdin
	os.Stdin = null
	defer func() { os.Stdin = saved }()
	_, _, err = Load(path)
	if !errors.Is(err, ErrNoTerminal) {
		t.Fatalf("err %v, want ErrNoTerminal", err)
	}
	if !strings.Contains(err.Error(), "passphrase required") {
		t.Errorf("message %q", err)
	}
}

func TestPlainKeyNeverAsks(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(legacyDir, "keys", "ed25519"))
	if err != nil {
		t.Fatal(err)
	}
	ask := func(string) ([]byte, error) { return nil, errors.New("asked") }
	if _, _, err := ParseWith("", data, nil, ask); err != nil {
		t.Fatal(err)
	}
}

func TestEncryptedDSAPEM(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(legacyDir, "keys", "dsa-1024"))
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := pem.Decode(data)
	enc, err := x509.EncryptPEMBlock(rand.Reader, plain.Type, plain.Bytes, []byte(passphrase), x509.PEMCipherAES128) //nolint:staticcheck // legacy PEM encryption of DSA key files
	if err != nil {
		t.Fatal(err)
	}
	encData := pem.EncodeToMemory(enc)

	f := &fakeAsk{answers: []string{"wrong", passphrase}}
	priv, _, err := ParseWith("dsa", encData, nil, f.ask)
	if err != nil {
		t.Fatal(err)
	}
	want, _, _ := Parse(data, nil)
	got, _ := store.MarshalKey(priv, "")
	exp, _ := store.MarshalKey(want, "")
	if string(got) != string(exp) {
		t.Fatal("decrypted DSA key differs")
	}
	f = &fakeAsk{answers: []string{"a", "b", "c"}}
	if _, _, err := ParseWith("dsa", encData, nil, f.ask); !errors.Is(err, ErrBadPassphrase) {
		t.Fatalf("err %v", err)
	}
}

func TestOnInterruptStop(t *testing.T) {
	called := make(chan struct{}, 1)
	stop := onInterrupt(func() { called <- struct{}{} })
	returned := make(chan struct{})
	go func() {
		stop()
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("stop does not return: the watcher is still running")
	}
	if len(called) != 0 {
		t.Error("handler called without an interrupt")
	}
}

func TestOnInterruptRunsHandler(t *testing.T) {
	called := make(chan struct{})
	stop := onInterrupt(func() { close(called) })
	defer stop()
	self, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := self.Signal(os.Interrupt); err != nil {
		t.Skipf("cannot interrupt the test process: %v", err)
	}
	select {
	case <-called:
	case <-time.After(5 * time.Second):
		t.Fatal("handler not called on interrupt")
	}
}

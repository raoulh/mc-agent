package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/raoulh/mc-agent/internal/keyfile"
	"github.com/raoulh/mc-agent/internal/store"
)

const pqKey = "internal/keyfile/testdata/id_mldsa44_ed25519"

func TestCLIAddPostQuantum(t *testing.T) {
	srv := device(t, "empty")
	out, errOut, code := run(t, "-m", srv.URL(), "cli", "-c", "add", "--key", pqKey)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	var keys []jsonKey
	if err := json.Unmarshal([]byte(out), &keys); err != nil || len(keys) != 1 {
		t.Fatalf("stdout is not the key list: %v %q", err, out)
	}
	if !strings.Contains(errOut, store.PostQuantumWarning) {
		t.Errorf("no post-quantum warning on stderr: %q", errOut)
	}

	pubData, err := os.ReadFile(pqKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Join(strings.Fields(string(pubData))[:2], " "); !strings.HasPrefix(keys[0].PublicKey, want+" ") {
		t.Errorf("PublicKey %.60q does not match the .pub file", keys[0].PublicKey)
	}
	if !strings.HasSuffix(keys[0].Fingerprint, "pq test (ssh-mldsa44-ed25519)") {
		t.Errorf("Fingerprint %q", keys[0].Fingerprint)
	}

	want, _, err := keyfile.Load(pqKey)
	if err != nil {
		t.Fatal(err)
	}
	priv, _, _ := run(t, "-m", srv.URL(), "private", "0")
	for _, exported := range []string{keys[0].PrivateKey, priv} {
		if b, _ := pem.Decode([]byte(exported)); b == nil || b.Type != "OPENSSH PRIVATE KEY" {
			t.Fatalf("not an OpenSSH private key: %.60q", exported)
		}
		got, comment, err := keyfile.Parse([]byte(exported), nil)
		if err != nil {
			t.Fatal(err)
		}
		if comment != "pq test" || !bytes.Equal(got.(*ssh.CompositePrivateKey).Bytes(), want.(*ssh.CompositePrivateKey).Bytes()) {
			t.Errorf("exported key differs from the key file (comment %q)", comment)
		}
	}
}

func TestCLIAddClassicKeyDoesNotWarn(t *testing.T) {
	srv := device(t, "empty")
	_, errOut, code := run(t, "-m", srv.URL(), "cli", "-c", "add", "--key", filepath.Join(legacyDir, "keys", "ed25519"))
	if code != 0 || errOut != "" {
		t.Errorf("exit %d, stderr %q", code, errOut)
	}
}

// ssh-keygen needs an authenticator to make an sk key: only the public part
// of the container is read before the refusal.
func writeSecurityKeyFile(t *testing.T) string {
	t.Helper()
	pub := ssh.Marshal(struct{ Name, Key, App string }{ssh.KeyAlgoSKED25519, strings.Repeat("k", 32), "ssh:"})
	body := ssh.Marshal(struct {
		Cipher, KDF, KDFOpts string
		N                    uint32
		Pub, Priv            []byte
	}{"none", "none", "", 1, pub, []byte("opaque")})
	data := pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: append([]byte("openssh-key-v1\x00"), body...)})
	path := filepath.Join(t.TempDir(), "id_ed25519_sk")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCLIAddSecurityKeyRefused(t *testing.T) {
	srv := device(t, "empty")
	out, _, _ := run(t, "-m", srv.URL(), "cli", "-c", "add", "--key", writeSecurityKeyFile(t))
	var e errorJSON
	if err := json.Unmarshal([]byte(out), &e); err != nil || !e.Error {
		t.Fatalf("not a JSON error: %q", out)
	}
	if !strings.Contains(e.ErrorMessage, "native FIDO2") {
		t.Errorf("refusal does not explain why: %q", e.ErrorMessage)
	}
	if n := len(srv.Received()); n != 0 {
		t.Errorf("device written %d times", n)
	}
}

// A device already full of post-quantum keys is left untouched.
func TestCLIAddTooLarge(t *testing.T) {
	var blobs [][]byte
	var node string
	for {
		k, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
		if err != nil {
			t.Fatal(err)
		}
		blob, err := store.MarshalKey(k, "filler")
		if err != nil {
			t.Fatal(err)
		}
		n, err := store.EncodeNode(append(blobs, blob))
		if err != nil {
			break
		}
		blobs, node = append(blobs, blob), n
	}
	srv := device(t, "")
	srv.SetNode(store.Service, node)

	out, errOut, _ := run(t, "-m", srv.URL(), "add", pqKey)
	if out != "" || !strings.Contains(errOut, "keys too large for the device") {
		t.Errorf("stdout %q, stderr %q", out, errOut)
	}
	if strings.Contains(errOut, store.PostQuantumWarning) {
		t.Error("warning printed although nothing was stored")
	}
	if n := len(srv.Received()); n != 0 {
		t.Errorf("device written %d times", n)
	}
}

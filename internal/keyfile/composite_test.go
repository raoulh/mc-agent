package keyfile

import (
	"bytes"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/raoulh/mc-agent/internal/store"
)

// Generated with ssh-keygen -t mldsa44-ed25519 -N "" -C "pq test" (OpenSSH 10.6).
const pqKeyFile = "testdata/id_mldsa44_ed25519"

func TestLoadCompositeKey(t *testing.T) {
	priv, comment, err := Load(pqKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	if comment != "pq test" {
		t.Fatalf("comment = %q", comment)
	}
	k, ok := priv.(*ssh.CompositePrivateKey)
	if !ok {
		t.Fatalf("key type %T", priv)
	}
	pubData, err := os.ReadFile(pqKeyFile + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	want, _, _, _, err := ssh.ParseAuthorizedKey(pubData)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := store.PublicKey(k)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pub.Marshal(), want.Marshal()) {
		t.Fatal("public key differs from the .pub file")
	}
	if _, ok := privateFields[pub.Type()]; !ok {
		t.Fatalf("%s has no private field count", pub.Type())
	}
}

func TestCompositePEMRoundTrip(t *testing.T) {
	priv, _, err := Load(pqKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	block, err := PEM(priv, "exported")
	if err != nil {
		t.Fatal(err)
	}
	if block.Type != "OPENSSH PRIVATE KEY" {
		t.Fatalf("PEM type %q", block.Type)
	}
	back, comment, err := Parse(pem.EncodeToMemory(block), nil)
	if err != nil {
		t.Fatal(err)
	}
	if comment != "exported" {
		t.Fatalf("comment = %q", comment)
	}
	got, ok := back.(*ssh.CompositePrivateKey)
	if !ok || !bytes.Equal(got.Bytes(), priv.(*ssh.CompositePrivateKey).Bytes()) {
		t.Fatal("exported key does not read back to the same key")
	}
	if _, err := PEM((*ssh.CompositePrivateKey)(nil), ""); err == nil {
		t.Fatal("nil composite key exported")
	}
}

// ssh-keygen needs an authenticator to make an sk key, so the container is built by hand.
func skKeyFile(typ string) []byte {
	pub := ssh.Marshal(struct {
		Name, Key, App string
	}{typ, strings.Repeat("k", 32), "ssh:"})
	body := ssh.Marshal(opensshContainer{
		CipherName:   "none",
		KdfName:      "none",
		NumKeys:      1,
		PubKey:       pub,
		PrivKeyBlock: []byte("opaque"),
	})
	return pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: append([]byte(opensshMagic), body...)})
}

func TestSecurityKeyFileRefused(t *testing.T) {
	for _, typ := range []string{ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256} {
		dir := t.TempDir()
		path := filepath.Join(dir, "id_sk")
		if err := os.WriteFile(path, skKeyFile(typ), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err := Load(path)
		if !errors.Is(err, store.ErrSecurityKey) {
			t.Fatalf("%s: err = %v", typ, err)
		}
		if !strings.Contains(err.Error(), typ) {
			t.Fatalf("%s: error does not name the type: %v", typ, err)
		}
	}
}

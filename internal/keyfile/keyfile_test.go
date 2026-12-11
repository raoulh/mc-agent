package keyfile

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/raoulh/mc-agent/internal/store"
)

const legacyDir = "../store/testdata/legacy"

// Comments given to ssh-keygen -C when the fixture keys were generated.
var legacyKeys = []struct{ name, comment string }{
	{"rsa-2048", "alice@example.com"},
	{"rsa-4096", "legacy key with spaces"},
	{"ecdsa-256", "légacy clé ✓"},
	{"ecdsa-384", "work-laptop"},
	{"ecdsa-521", ""},
	{"ed25519", "ed25519 test key 2026"},
	{"dsa-1024", "dsa legacy key"},
}

// A key file read by the new code must produce the blob the original code stored.
func TestLegacyKeysGiveLegacyBlobs(t *testing.T) {
	for _, k := range legacyKeys {
		t.Run(k.name, func(t *testing.T) {
			priv, comment, err := Load(filepath.Join(legacyDir, "keys", k.name))
			if err != nil {
				t.Fatal(err)
			}
			// The PEM DSA file has neither an embedded comment nor a .pub.
			wantComment := k.comment
			if k.name == "dsa-1024" {
				wantComment = ""
			}
			if comment != wantComment {
				t.Errorf("comment %q, want %q", comment, wantComment)
			}
			blob, err := store.MarshalKey(priv, k.comment)
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(filepath.Join(legacyDir, "blobs", k.name+".bin"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(blob, want) {
				t.Fatal("blob differs from the legacy blob")
			}
		})
	}
}

func TestDSAPEMRoundTrip(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(legacyDir, "keys", "dsa-1024"))
	if err != nil {
		t.Fatal(err)
	}
	priv, _, err := Parse(data, nil)
	if err != nil {
		t.Fatal(err)
	}
	block, err := PEM(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := pem.EncodeToMemory(block); !bytes.Equal(got, data) {
		t.Fatalf("PEM export differs:\n%s", got)
	}
	block, _ = pem.Decode(data)
	block.Bytes[len(block.Bytes)-1] ^= 1 // last byte of X
	if _, _, err := Parse(pem.EncodeToMemory(block), nil); err == nil {
		t.Fatal("inconsistent DSA key accepted")
	}
}

func TestCommentFallbackToPub(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := PEM(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(block)
	for pub, want := range map[string]string{
		"ssh-ed25519 AAAA a comment with spaces\n": "a comment with spaces",
		"ssh-ed25519 AAAA single\r\n":              "single",
		"ssh-ed25519 AAAA":                         "",
		"":                                         "",
	} {
		_, c, err := Parse(data, []byte(pub))
		if err != nil || c != want {
			t.Errorf("pub %q: comment %q (err %v), want %q", pub, c, err, want)
		}
	}
	_, c, err := Parse(data, []byte("ssh-ed25519 AAAA other\n"))
	if err != nil || c != "other" {
		t.Fatalf("got %q, %v", c, err)
	}
	block, _ = PEM(priv, "inside")
	if _, c, _ := Parse(pem.EncodeToMemory(block), []byte("ssh-ed25519 AAAA other\n")); c != "inside" {
		t.Fatalf("container comment not preferred: %q", c)
	}
}

func TestParseErrors(t *testing.T) {
	if _, _, err := Load(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing file accepted")
	}
	if _, _, err := Parse([]byte("not a key"), nil); err == nil {
		t.Fatal("garbage accepted")
	}
	if _, err := PEM("x", ""); err == nil {
		t.Fatal("unsupported type exported")
	}
}

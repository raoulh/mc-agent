package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

const legacyDir = "testdata/legacy"

// Order of node_data/all.b64.
var legacyKeys = []struct{ name, typ, comment string }{
	{"rsa-2048", "ssh-rsa", "alice@example.com"},
	{"rsa-4096", "ssh-rsa", "legacy key with spaces"},
	{"ecdsa-256", "ecdsa-sha2-nistp256", "légacy clé ✓"},
	{"ecdsa-384", "ecdsa-sha2-nistp384", "work-laptop"},
	{"ecdsa-521", "ecdsa-sha2-nistp521", ""},
	{"ed25519", "ssh-ed25519", "ed25519 test key 2026"},
	{"dsa-1024", "ssh-dss", "dsa legacy key"},
}

func readLegacy(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(legacyDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLegacyFixtures(t *testing.T) {
	for _, k := range legacyKeys {
		t.Run(k.name, func(t *testing.T) {
			blob := readLegacy(t, "blobs/"+k.name+".bin")
			e := ParseEntry(blob)
			if e.Err != nil || e.Key == nil {
				t.Fatalf("parse: %v", e.Err)
			}
			if e.Type != k.typ || e.Key.Comment != k.comment {
				t.Fatalf("got type %q comment %q, want %q %q", e.Type, e.Key.Comment, k.typ, k.comment)
			}
			re, err := MarshalKey(e.Key.PrivateKey, e.Key.Comment)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(re, blob) {
				t.Fatal("re-marshalled blob differs from the legacy blob")
			}
			pub, err := AgentKey(e.Key)
			if err != nil || pub.Format != k.typ {
				t.Fatalf("public key: %v, format %v", err, pub)
			}

			nodeData := string(readLegacy(t, "node_data/"+k.name+".b64"))
			blobs, err := DecodeNode(nodeData)
			if err != nil {
				t.Fatal(err)
			}
			if len(blobs) != 1 || !bytes.Equal(blobs[0], blob) {
				t.Fatal("node_data does not hold the legacy blob")
			}
			enc, err := EncodeNode(blobs)
			if err != nil || enc != nodeData {
				t.Fatalf("re-encoded node_data differs (err %v)", err)
			}
		})
	}

	t.Run("all", func(t *testing.T) {
		nodeData := string(readLegacy(t, "node_data/all.b64"))
		blobs, err := DecodeNode(nodeData)
		if err != nil {
			t.Fatal(err)
		}
		if len(blobs) != len(legacyKeys) {
			t.Fatalf("got %d blobs, want %d", len(blobs), len(legacyKeys))
		}
		for i, k := range legacyKeys {
			if !bytes.Equal(blobs[i], readLegacy(t, "blobs/"+k.name+".bin")) {
				t.Errorf("blob %d differs from %s", i, k.name)
			}
		}
		enc, err := EncodeNode(blobs)
		if err != nil || enc != nodeData {
			t.Fatalf("re-encoded node_data differs (err %v)", err)
		}
	})

	t.Run("empty", func(t *testing.T) {
		nodeData := string(readLegacy(t, "node_data/empty.b64"))
		blobs, err := DecodeNode(nodeData)
		if err != nil || len(blobs) != 0 {
			t.Fatalf("got %d blobs, err %v", len(blobs), err)
		}
		for _, in := range [][][]byte{nil, {}} {
			enc, err := EncodeNode(in)
			if err != nil || enc != nodeData {
				t.Fatalf("EncodeNode(%#v) = %q, %v; want %q", in, enc, err, nodeData)
			}
		}
	})

	t.Run("unknown type kept", func(t *testing.T) {
		all, err := DecodeNode(string(readLegacy(t, "node_data/all.b64")))
		if err != nil {
			t.Fatal(err)
		}
		unknown := ssh.Marshal(struct {
			Type    string `sshtype:"17"`
			Payload []byte
			Comment string
		}{"sk-ssh-ed25519@openssh.com", []byte{1, 2, 3}, "future"})
		blobs := append(append(append([][]byte{}, all[:3]...), unknown), all[3:]...)
		nodeData, err := EncodeNode(blobs)
		if err != nil {
			t.Fatal(err)
		}
		n := &memNode{data: nodeData, found: true}
		entries, err := Load(context.Background(), n)
		if err != nil {
			t.Fatal(err)
		}
		if e := entries[3]; e.Key != nil || e.Err == nil || e.Type != "sk-ssh-ed25519@openssh.com" {
			t.Fatalf("unknown entry: %+v", e)
		}
		for i, e := range entries {
			if i != 3 && e.Key == nil {
				t.Fatalf("entry %d not parsed: %v", i, e.Err)
			}
		}
		if err := Save(context.Background(), n, entries); err != nil {
			t.Fatal(err)
		}
		if n.data != nodeData {
			t.Fatal("saving the loaded entries changed the node")
		}
	})
}

type memNode struct {
	data  string
	found bool
	err   error
}

func (m *memNode) GetDataNode(context.Context, string) (string, bool, error) {
	return m.data, m.found, m.err
}

func (m *memNode) SetDataNode(_ context.Context, _ string, d string) error {
	m.data, m.found = d, true
	return nil
}

func TestLoadMissingNode(t *testing.T) {
	entries, err := Load(context.Background(), &memNode{})
	if err != nil || len(entries) != 0 {
		t.Fatalf("got %v, %v", entries, err)
	}
	want := errors.New("boom")
	if _, err := Load(context.Background(), &memNode{err: want}); !errors.Is(err, want) {
		t.Fatalf("got %v", err)
	}
	if _, err := Load(context.Background(), &memNode{data: "!!", found: true}); err == nil {
		t.Fatal("bad base64 accepted")
	}
}

func TestMarshalKeyEd25519ValueAndPointer(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a, err := MarshalKey(priv, "c")
	if err != nil {
		t.Fatal(err)
	}
	b, err := MarshalKey(&priv, "c")
	if err != nil || !bytes.Equal(a, b) {
		t.Fatalf("pointer form differs (err %v)", err)
	}
	e := ParseEntry(a)
	if e.Key == nil || e.Key.Comment != "c" {
		t.Fatalf("round trip: %+v", e)
	}
}

func TestMarshalKeyRejectsUnsupported(t *testing.T) {
	for _, k := range []any{nil, "x", ed25519.PrivateKey{1, 2}, (*ed25519.PrivateKey)(nil)} {
		if b, err := MarshalKey(k, ""); err == nil || b != nil {
			t.Errorf("MarshalKey(%T) = %d bytes, %v", k, len(b), err)
		}
	}
}

func TestParseEntryRejectsBadBlobs(t *testing.T) {
	good := readLegacy(t, "blobs/ecdsa-256.bin")
	bad := bytes.Clone(good)
	bad[len(bad)-20] ^= 0xff // inside the private scalar: no longer matches the public key
	for name, b := range map[string][]byte{
		"empty":     nil,
		"truncated": good[:10],
		"mismatch":  bad,
	} {
		if e := ParseEntry(b); e.Key != nil || e.Err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

func TestEncodeNodeTooLarge(t *testing.T) {
	_, err := EncodeNode([][]byte{make([]byte, MaxNodeSize)})
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("got %v", err)
	}
	if _, err := EncodeNode([][]byte{make([]byte, MaxNodeSize-64)}); err != nil {
		t.Fatalf("payload under the limit refused: %v", err)
	}
}

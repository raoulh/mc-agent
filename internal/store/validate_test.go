package store

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"math/big"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// forgedEd25519 returns a key whose public half belongs to another key.
func forgedEd25519(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bad := bytes.Clone(priv)
	copy(bad[32:], other[32:])
	return bad
}

// rejectedAndKept checks that a blob is unusable but written back unchanged.
func rejectedAndKept(t *testing.T, name string, blob []byte) {
	t.Helper()
	e := ParseEntry(blob)
	if e.Key != nil || e.Err == nil {
		t.Errorf("%s: parsed", name)
		return
	}
	good := readLegacy(t, "blobs/ed25519.bin")
	n := &memNode{}
	if err := Save(context.Background(), n, []Entry{ParseEntry(good), e}); err != nil {
		t.Fatalf("%s: save: %v", name, err)
	}
	blobs, err := DecodeNode(n.data)
	if err != nil || len(blobs) != 2 || !bytes.Equal(blobs[0], good) || !bytes.Equal(blobs[1], blob) {
		t.Errorf("%s: not written back byte for byte (err %v)", name, err)
	}
}

func TestEd25519PublicHalfChecked(t *testing.T) {
	bad := forgedEd25519(t)
	blob, err := MarshalKey(bad, "forged")
	if err != nil {
		t.Fatal(err)
	}
	rejectedAndKept(t, "forged key", blob)

	// Consistent private key, but a Pub field of another key.
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rejectedAndKept(t, "pub field", ssh.Marshal(ed25519KeyMsg{
		Type: ssh.KeyAlgoED25519, Pub: bad[32:], Priv: priv,
	}))

	// A certificate issued for the forged public half.
	certBlob, err := MarshalAddedKey(agent.AddedKey{PrivateKey: bad, Certificate: certify(t, bad)})
	if err != nil {
		t.Fatal(err)
	}
	rejectedAndKept(t, "certificate of forged key", certBlob)

	// A certificate of another key next to a valid private key.
	rejectedAndKept(t, "certificate of another key", ssh.Marshal(ed25519CertMsg{
		Type:      ssh.CertAlgoED25519v01,
		CertBytes: certify(t, forgedEd25519(t)).Marshal(),
		Pub:       priv[32:],
		Priv:      priv,
	}))
}

func TestCertTypeMustMatchBlobType(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := MarshalAddedKey(agent.AddedKey{PrivateKey: k, Certificate: certify(t, k)})
	if err != nil {
		t.Fatal(err)
	}
	if e := ParseEntry(blob); e.Err != nil {
		t.Fatalf("valid certificate refused: %v", e.Err)
	}
	var msg ecdsaCertMsg
	if err := ssh.Unmarshal(blob, &msg); err != nil {
		t.Fatal(err)
	}
	msg.Type = ssh.CertAlgoECDSA384v01
	rejectedAndKept(t, "ecdsa type", ssh.Marshal(msg))
}

func TestCompositeEd25519HalfChecked(t *testing.T) {
	blob, err := MarshalKey(compositeKey(t), "")
	if err != nil {
		t.Fatal(err)
	}
	var msg compositeKeyMsg
	if err := ssh.Unmarshal(blob, &msg); err != nil {
		t.Fatal(err)
	}
	// The Ed25519 public key is the last 32 bytes of Pub.
	msg.Pub = bytes.Clone(msg.Pub)
	msg.Pub[len(msg.Pub)-1] ^= 1
	rejectedAndKept(t, "composite ed25519 half", ssh.Marshal(msg))
}

func TestRSAModulusBound(t *testing.T) {
	n := new(big.Int).Lsh(big.NewInt(1), maxRSABits) // maxRSABits+1 bits
	blob := ssh.Marshal(rsaKeyMsg{
		Type: ssh.KeyAlgoRSA, N: n, E: big.NewInt(65537),
		D: big.NewInt(1), Iqmp: big.NewInt(1), P: big.NewInt(1), Q: big.NewInt(1),
	})
	e := ParseEntry(blob)
	if e.Key != nil || e.Err == nil || !strings.Contains(e.Err.Error(), "modulus") {
		t.Fatalf("oversized modulus: %+v", e)
	}
	rejectedAndKept(t, "rsa modulus", blob)
}

func TestDSAValidated(t *testing.T) {
	good := readLegacy(t, "blobs/dsa-1024.bin")
	if e := ParseEntry(good); e.Err != nil {
		t.Fatalf("legacy DSA key refused: %v", e.Err)
	}
	var msg dsaKeyMsg
	if err := ssh.Unmarshal(good, &msg); err != nil {
		t.Fatal(err)
	}
	one := big.NewInt(1)
	mutate := func(f func(m *dsaKeyMsg)) []byte {
		m := msg
		f(&m)
		return ssh.Marshal(m)
	}
	for name, b := range map[string][]byte{
		"y not g^x":      mutate(func(m *dsaKeyMsg) { m.Y = new(big.Int).Add(m.Y, one) }),
		"x zero":         mutate(func(m *dsaKeyMsg) { m.X = big.NewInt(0) }),
		"x not below q":  mutate(func(m *dsaKeyMsg) { m.X = new(big.Int).Set(m.Q) }),
		"g one":          mutate(func(m *dsaKeyMsg) { m.G = one }),
		"g order not q":  mutate(func(m *dsaKeyMsg) { m.G = new(big.Int).Sub(m.P, one) }),
		"q odd size":     mutate(func(m *dsaKeyMsg) { m.Q = new(big.Int).Rsh(m.Q, 1) }),
		"q not dividing": mutate(func(m *dsaKeyMsg) { m.P = new(big.Int).Add(m.P, big.NewInt(2)) }),
		"p too large": mutate(func(m *dsaKeyMsg) {
			m.P = new(big.Int).Add(new(big.Int).Lsh(one, maxDSABits), one)
		}),
	} {
		rejectedAndKept(t, name, b)
	}
}

func TestDecodeNodeBound(t *testing.T) {
	if _, err := DecodeNode(strings.Repeat("A", maxNodeDataLen+1)); err == nil || !strings.Contains(err.Error(), "maximum") {
		t.Fatalf("oversized node data: %v", err)
	}
	nodeData, err := EncodeNode([][]byte{make([]byte, MaxNodeSize-64)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeNode(nodeData); err != nil {
		t.Fatalf("node at the device limit refused: %v", err)
	}
}

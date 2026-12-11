package store

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func compositeKey(t *testing.T) *ssh.CompositePrivateKey {
	t.Helper()
	k, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func compositeCert(t *testing.T, k *ssh.CompositePrivateKey) *ssh.Certificate {
	t.Helper()
	pub, err := ssh.NewPublicKey(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	_, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{
		Key:             pub,
		CertType:        ssh.UserCert,
		KeyId:           "pq",
		ValidPrincipals: []string{"alice"},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return cert
}

// keyringAccepts sends blob as an ADD_IDENTITY request to the x/crypto agent
// server, which reads the same format as OpenSSH.
func keyringAccepts(t *testing.T, blob []byte) []*agent.Key {
	t.Helper()
	kr := agent.NewKeyring()
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close() }()
	go func() {
		_ = agent.ServeAgent(kr, c2)
		_ = c2.Close()
	}()
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(blob))) //nolint:gosec // test blobs are a few KiB
	if _, err := c1.Write(append(frame, blob...)); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 5)
	if _, err := io.ReadFull(c1, reply); err != nil {
		t.Fatal(err)
	}
	if reply[4] != 6 {
		t.Fatalf("agent replied %d, want SUCCESS", reply[4])
	}
	keys, err := kr.List()
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func TestCompositeKeyRoundTrip(t *testing.T) {
	k := compositeKey(t)
	blob, err := MarshalKey(k, "pq key")
	if err != nil {
		t.Fatal(err)
	}
	e := ParseEntry(blob)
	if e.Err != nil || e.Type != ssh.KeyAlgoMLDSA44Ed25519 || e.Key.Comment != "pq key" {
		t.Fatalf("parse: %+v", e)
	}
	got, ok := e.Key.PrivateKey.(*ssh.CompositePrivateKey)
	if !ok || !bytes.Equal(got.Bytes(), k.Bytes()) {
		t.Fatalf("private key differs: %T", e.Key.PrivateKey)
	}
	if re, err := MarshalAddedKey(*e.Key); err != nil || !bytes.Equal(re, blob) {
		t.Fatalf("re-marshal differs (err %v)", err)
	}
	pub, err := AgentKey(e.Key)
	if err != nil || pub.Format != ssh.KeyAlgoMLDSA44Ed25519 {
		t.Fatalf("public key: %v %v", pub, err)
	}
	keys := keyringAccepts(t, blob)
	if len(keys) != 1 || keys[0].Comment != "pq key" || !bytes.Equal(keys[0].Blob, pub.Blob) {
		t.Fatalf("x/crypto read %v", keys)
	}
}

func TestCompositeCertRoundTrip(t *testing.T) {
	k := compositeKey(t)
	cert := compositeCert(t, k)
	blob, err := MarshalAddedKey(agent.AddedKey{PrivateKey: k, Certificate: cert, Comment: "pq cert"})
	if err != nil {
		t.Fatal(err)
	}
	e := ParseEntry(blob)
	if e.Err != nil || e.Type != ssh.CertAlgoMLDSA44Ed25519 || e.Key.Comment != "pq cert" {
		t.Fatalf("parse: %+v", e)
	}
	if !bytes.Equal(e.Key.Certificate.Marshal(), cert.Marshal()) {
		t.Fatal("certificate differs")
	}
	if re, err := MarshalAddedKey(*e.Key); err != nil || !bytes.Equal(re, blob) {
		t.Fatalf("re-marshal differs (err %v)", err)
	}
	keys := keyringAccepts(t, blob)
	if len(keys) != 1 || keys[0].Format != ssh.CertAlgoMLDSA44Ed25519 {
		t.Fatalf("x/crypto read %v", keys)
	}
}

func TestCompositeRejectsMismatch(t *testing.T) {
	k, other := compositeKey(t), compositeKey(t)
	blob, err := MarshalKey(k, "")
	if err != nil {
		t.Fatal(err)
	}
	var msg compositeKeyMsg
	if err := ssh.Unmarshal(blob, &msg); err != nil {
		t.Fatal(err)
	}

	wrongPriv := msg
	wrongPriv.Priv = other.Bytes()
	shortPriv := msg
	shortPriv.Priv = msg.Priv[:32]
	cert := compositeCert(t, other)
	wrongCert := ssh.Marshal(compositeCertMsg{Type: cert.Type(), CertBytes: cert.Marshal(), Priv: k.Bytes()})
	ed := compositeCert(t, k)
	wrongType := ssh.Marshal(compositeCertMsg{Type: ssh.CertAlgoED25519v01, CertBytes: ed.Marshal(), Priv: k.Bytes()})
	notCert := ssh.Marshal(compositeCertMsg{Type: ssh.CertAlgoMLDSA44Ed25519, CertBytes: ed.Key.Marshal(), Priv: k.Bytes()})

	for name, b := range map[string][]byte{
		"private key of another key": ssh.Marshal(wrongPriv),
		"short private key":          ssh.Marshal(shortPriv),
		"certificate of another key": wrongCert,
		"cert type mismatch":         wrongType,
		"not a certificate":          notCert,
	} {
		if e := ParseEntry(b); e.Key != nil || e.Err == nil {
			t.Errorf("%s: parsed", name)
		}
	}

	if _, err := MarshalAddedKey(agent.AddedKey{PrivateKey: k, Certificate: cert}); err == nil {
		t.Error("certificate of another key marshalled")
	}
	if _, err := MarshalKey((*ssh.CompositePrivateKey)(nil), ""); err == nil {
		t.Error("nil composite key marshalled")
	}
}

func TestMarshalAddedKeyLegacyUnchanged(t *testing.T) {
	for _, k := range legacyKeys {
		blob := readLegacy(t, "blobs/"+k.name+".bin")
		e := ParseEntry(blob)
		if e.Key == nil {
			t.Fatalf("%s: %v", k.name, e.Err)
		}
		re, err := MarshalAddedKey(*e.Key)
		if err != nil || !bytes.Equal(re, blob) {
			t.Errorf("%s: differs from the legacy blob (err %v)", k.name, err)
		}
	}
}

func TestKeyTypeClasses(t *testing.T) {
	for typ, want := range map[string][2]bool{
		ssh.KeyAlgoMLDSA44Ed25519:  {true, false},
		ssh.CertAlgoMLDSA44Ed25519: {true, false},
		ssh.KeyAlgoED25519:         {false, false},
		ssh.KeyAlgoSKED25519:       {false, true},
		ssh.KeyAlgoSKECDSA256:      {false, true},
		ssh.CertAlgoSKED25519v01:   {false, true},
	} {
		if IsPostQuantum(typ) != want[0] || IsSecurityKey(typ) != want[1] {
			t.Errorf("%s: post-quantum %v, security key %v", typ, IsPostQuantum(typ), IsSecurityKey(typ))
		}
	}
}

func TestEncodeNodeTooLargeSaysWhy(t *testing.T) {
	blob, err := MarshalKey(compositeKey(t), "")
	if err != nil {
		t.Fatal(err)
	}
	var blobs [][]byte
	for range 40 {
		blobs = append(blobs, blob)
	}
	_, err = EncodeNode(blobs)
	if err == nil || !strings.Contains(err.Error(), "40 keys") || !strings.Contains(err.Error(), "maximum is 51200") {
		t.Fatalf("got %v", err)
	}
}

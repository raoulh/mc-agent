package store

import (
	"bytes"
	"crypto/dsa" //nolint:staticcheck // DSA certificates must be refused
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const updateVectorsEnv = "MC_AGENT_UPDATE_CERT_VECTORS"

func certKeys(t *testing.T) map[string]any {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]any{"rsa": rsaKey, "ed25519": edKey, "composite": compositeKey(t)}
	for name, c := range map[string]elliptic.Curve{"ecdsa256": elliptic.P256(), "ecdsa384": elliptic.P384(), "ecdsa521": elliptic.P521()} {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys[name] = k
	}
	return keys
}

func certify(t *testing.T, priv any) *ssh.Certificate {
	t.Helper()
	pub, err := PublicKey(priv)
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
		KeyId:           "test",
		ValidPrincipals: []string{"alice"},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return cert
}

// clientMessage returns the ADD_IDENTITY message x/crypto ssh/agent writes
// for k, without its length prefix.
func clientMessage(t *testing.T, k agent.AddedKey) []byte {
	t.Helper()
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close() }()
	msg := make(chan []byte, 1)
	go func() {
		defer func() { _ = c2.Close() }()
		var n [4]byte
		if _, err := io.ReadFull(c2, n[:]); err != nil {
			msg <- nil
			return
		}
		body := make([]byte, binary.BigEndian.Uint32(n[:]))
		if _, err := io.ReadFull(c2, body); err != nil {
			msg <- nil
			return
		}
		_, _ = c2.Write([]byte{0, 0, 0, 1, 6})
		msg <- body
	}()
	if err := agent.NewClient(c1).Add(k); err != nil {
		t.Fatal(err)
	}
	body := <-msg
	if body == nil {
		t.Fatal("agent client wrote no message")
	}
	return body
}

func vectorPath(name string) string {
	return filepath.Join("testdata", "certs", name+".bin")
}

func TestCertBlobMatchesAgentClient(t *testing.T) {
	update := os.Getenv(updateVectorsEnv) != ""
	if update {
		if err := os.MkdirAll(filepath.Join("testdata", "certs"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, priv := range certKeys(t) {
		t.Run(name, func(t *testing.T) {
			added := agent.AddedKey{PrivateKey: priv, Certificate: certify(t, priv), Comment: "cert " + name}
			blob, err := MarshalAddedKey(added)
			if err != nil {
				t.Fatal(err)
			}
			if want := clientMessage(t, added); !bytes.Equal(blob, want) {
				t.Fatalf("blob differs from the x/crypto client message\n got %x\nwant %x", blob, want)
			}
			if update {
				if err := os.WriteFile(vectorPath(name), blob, 0o600); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestCertVectors(t *testing.T) {
	files, err := filepath.Glob(vectorPath("*"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no vectors (err %v); run with %s=1", err, updateVectorsEnv)
	}
	for _, f := range files {
		name := filepath.Base(f)
		t.Run(name, func(t *testing.T) {
			blob, err := os.ReadFile(f) //nolint:gosec // test vectors
			if err != nil {
				t.Fatal(err)
			}
			e := ParseEntry(blob)
			if e.Err != nil || e.Key == nil || e.Key.Certificate == nil {
				t.Fatalf("parse: %+v", e)
			}
			re, err := MarshalAddedKey(*e.Key)
			if err != nil || !bytes.Equal(re, blob) {
				t.Fatalf("re-marshal differs (err %v)", err)
			}
			if want := clientMessage(t, *e.Key); !bytes.Equal(want, blob) {
				t.Fatal("vector differs from the x/crypto client message")
			}
			keys := keyringAccepts(t, blob)
			if len(keys) != 1 || keys[0].Format != e.Type {
				t.Fatalf("x/crypto read %v, want one %s", keys, e.Type)
			}
		})
	}
}

// The first versions read the RSA primes in the opposite order and rebuilt
// the CRT values: a certificate blob must stay usable by that reader.
func TestRSACertBlobReadByFirstVersion(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert := certify(t, k)
	blob, err := MarshalAddedKey(agent.AddedKey{PrivateKey: k, Certificate: cert})
	if err != nil {
		t.Fatal(err)
	}
	var m rsaCertMsg
	if err := ssh.Unmarshal(blob, &m); err != nil {
		t.Fatal(err)
	}
	old := rsa.PrivateKey{
		PublicKey: k.PublicKey,
		D:         m.D,
		Primes:    []*big.Int{m.Q, m.P},
	}
	old.Precompute()
	signer, err := ssh.NewSignerFromKey(&old)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.Sign(rand.Reader, []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.Key.Verify([]byte("data"), sig); err != nil {
		t.Fatal(err)
	}
}

func TestMarshalAddedKeyCertErrors(t *testing.T) {
	a, b := certKeys(t), certKeys(t)
	if _, err := MarshalAddedKey(agent.AddedKey{PrivateKey: a["ed25519"], Certificate: certify(t, b["ed25519"])}); err == nil {
		t.Error("certificate of another key accepted")
	}
	d := new(dsa.PrivateKey)
	if err := dsa.GenerateParameters(&d.Parameters, rand.Reader, dsa.L1024N160); err != nil { //nolint:staticcheck // DSA is only read
		t.Fatal(err)
	}
	if err := dsa.GenerateKey(d, rand.Reader); err != nil { //nolint:staticcheck // same
		t.Fatal(err)
	}
	if _, err := MarshalAddedKey(agent.AddedKey{PrivateKey: d, Certificate: certify(t, b["ed25519"])}); err == nil {
		t.Error("certificate on a DSA key accepted")
	}
}

func TestMarshalAddedKeyPlainUnchanged(t *testing.T) {
	for name, priv := range certKeys(t) {
		want, err := MarshalKey(priv, "plain")
		if err != nil {
			t.Fatal(err)
		}
		got, err := MarshalAddedKey(agent.AddedKey{PrivateKey: priv, Comment: "plain"})
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: plain key differs (err %v)", name, err)
		}
	}
}

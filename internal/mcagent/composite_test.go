package mcagent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/raoulh/mc-agent/internal/moolticute"
	"github.com/raoulh/mc-agent/internal/moolticute/mctest"
	"github.com/raoulh/mc-agent/internal/store"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newWarnAgent(t *testing.T, n store.Node) (*syncBuffer, agent.ExtendedAgent) {
	t.Helper()
	a := New(n, time.Hour)
	w := &syncBuffer{}
	a.warn = w
	return w, serve(t, a)
}

func compositeKey(t *testing.T) *ssh.CompositePrivateKey {
	t.Helper()
	k, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestAddCompositeSignsAndPersists(t *testing.T) {
	mc := mctest.New(t)
	w, c := newWarnAgent(t, &moolticute.Client{URL: mc.URL()})
	k := compositeKey(t)
	if err := c.Add(agent.AddedKey{PrivateKey: k, Comment: "pq key"}); err != nil {
		t.Fatal(err)
	}

	nodeData, ok := mc.Node(store.Service)
	if !ok {
		t.Fatal("nothing written to the device")
	}
	want, err := store.MarshalKey(k, "pq key")
	if err != nil {
		t.Fatal(err)
	}
	if got := blobs(t, nodeData); len(got) != 1 || !bytes.Equal(got[0], want) {
		t.Fatalf("device holds %d blobs, not the composite blob", len(got))
	}
	if !strings.Contains(w.String(), "older mc-agent versions cannot read") {
		t.Fatalf("no post-quantum warning, got %q", w.String())
	}

	pub, err := ssh.NewPublicKey(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("data to sign")
	sig, err := c.Sign(pub, data)
	if err != nil {
		t.Fatal(err)
	}
	if sig.Format != ssh.KeyAlgoMLDSA44Ed25519 {
		t.Fatalf("signature format %q", sig.Format)
	}
	if err := pub.Verify(data, sig); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}
}

func TestAddClassicKeyDoesNotWarn(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	w, c := newWarnAgent(t, &memNode{})
	if err := c.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	if w.String() != "" {
		t.Fatalf("unexpected warning %q", w.String())
	}
}

func TestAddCompositeCertificate(t *testing.T) {
	k := compositeKey(t)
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
	cert := &ssh.Certificate{Key: pub, CertType: ssh.UserCert, ValidPrincipals: []string{"alice"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}

	n := &memNode{}
	_, c := newWarnAgent(t, n)
	for range 2 {
		if err := c.Add(agent.AddedKey{PrivateKey: k, Certificate: cert, Comment: "pq cert"}); err != nil {
			t.Fatal(err)
		}
	}
	data, _, sets := n.snapshot()
	if sets != 1 {
		t.Fatalf("device written %d times, want 1", sets)
	}
	if e := store.ParseEntry(blobs(t, data)[0]); e.Type != ssh.CertAlgoMLDSA44Ed25519 || e.Key == nil {
		t.Fatalf("device entry %q: %v", e.Type, e.Err)
	}
	sig, err := c.Sign(cert, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.Verify([]byte("x"), sig); err != nil {
		t.Fatal(err)
	}
}

func TestAddCompositeTooLarge(t *testing.T) {
	n := &memNode{}
	_, c := newWarnAgent(t, n)
	var err error
	for i := 0; err == nil && i < 40; i++ {
		err = c.Add(agent.AddedKey{PrivateKey: compositeKey(t)})
	}
	if err == nil {
		t.Fatal("40 post-quantum keys accepted")
	}
	keys, lerr := c.List()
	if lerr != nil {
		t.Fatal(lerr)
	}
	data, _, _ := n.snapshot()
	if len(keys) != len(blobs(t, data)) {
		t.Fatalf("refused key still usable: %d keys in memory, %d on the device", len(keys), len(blobs(t, data)))
	}
}

// addFrame builds an ADD_IDENTITY request of the given key type: the agent
// must refuse it on the type alone.
func addFrame(typ string) []byte {
	body := ssh.Marshal(struct {
		Type string `sshtype:"17"`
		Rest []byte `ssh:"rest"`
	}{Type: typ, Rest: []byte{0, 0, 0, 0}})
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...) //nolint:gosec // a few bytes
}

func TestSecurityKeyRefused(t *testing.T) {
	n := fixtureNode(t, "ed25519.b64")
	a := New(n, time.Hour)
	w := &syncBuffer{}
	a.warn = w
	c1, c2 := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- a.Serve(c2) }()
	t.Cleanup(a.Close)

	for _, typ := range []string{ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256, ssh.CertAlgoSKED25519v01} {
		if _, err := c1.Write(addFrame(typ)); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, 5)
		if _, err := io.ReadFull(c1, reply); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(reply, failureReply) {
			t.Fatalf("%s: reply %v, want FAILURE", typ, reply)
		}
		if !strings.Contains(w.String(), typ) || !strings.Contains(w.String(), "native FIDO2") {
			t.Fatalf("%s: no explanation, got %q", typ, w.String())
		}
	}
	// The connection still serves other requests.
	keys, err := agent.NewClient(c1).List()
	if err != nil || len(keys) != 1 {
		t.Fatalf("list after refusal: %v, %v", keys, err)
	}
	if _, _, sets := n.snapshot(); sets != 0 {
		t.Fatal("device written")
	}
	_ = c1.Close()
	if err := <-done; !errors.Is(err, io.EOF) {
		t.Fatalf("Serve returned %v, want EOF", err)
	}
}

func TestServeRejectsBadSize(t *testing.T) {
	for _, size := range []uint32{0, maxRequest + 1} {
		a := New(&memNode{}, time.Hour)
		r := bytes.NewReader(binary.BigEndian.AppendUint32(nil, size))
		err := a.Serve(struct {
			io.Reader
			io.Writer
		}{r, io.Discard})
		if err == nil || errors.Is(err, io.EOF) {
			t.Errorf("size %d: %v", size, err)
		}
		a.Close()
	}
}

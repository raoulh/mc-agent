package mcagent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/raoulh/mc-agent/internal/store"
)

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func listed(t *testing.T, a *Agent) []*agent.Key {
	t.Helper()
	keys, err := a.List()
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func hasKey(keys []*agent.Key, blob []byte) bool {
	for _, k := range keys {
		if bytes.Equal(k.Blob, blob) {
			return true
		}
	}
	return false
}

// ssh-add -D while the keys are being read must not let the read bring them back.
func TestRemoveAllDuringLoad(t *testing.T) {
	n := fixtureNode(t, "all.b64")
	hold := make(chan struct{})
	n.getHold = hold
	a := New(n, time.Hour)
	defer a.Close()
	got := make(chan []*agent.Key, 1)
	go func() {
		keys, _ := a.List()
		got <- keys
	}()
	waitFor(t, "the device read", func() bool { _, gets, _ := n.snapshot(); return gets == 1 })
	if err := a.RemoveAll(); err != nil {
		t.Fatal(err)
	}
	close(hold)
	if keys := <-got; len(keys) != 0 {
		t.Fatalf("read in progress listed %d keys after RemoveAll", len(keys))
	}
	if keys := listed(t, a); len(keys) != 0 {
		t.Fatalf("%d keys after RemoveAll", len(keys))
	}
}

// ssh-add -d while an addition waits on the device must not be undone by it.
func TestRemoveDuringAdd(t *testing.T) {
	n := fixtureNode(t, "all.b64")
	a := New(n, time.Hour)
	defer a.Close()
	keys := listed(t, a)
	removed, err := ssh.ParsePublicKey(keys[2].Blob)
	if err != nil {
		t.Fatal(err)
	}
	hold := make(chan struct{})
	n.mu.Lock()
	n.hold = hold
	n.mu.Unlock()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	added := make(chan error, 1)
	go func() { added <- a.Add(agent.AddedKey{PrivateKey: priv}) }()
	waitFor(t, "the addition to read the device", func() bool { _, gets, _ := n.snapshot(); return gets == 2 })
	if err := a.Remove(removed); err != nil {
		t.Fatal(err)
	}
	close(hold)
	if err := <-added; err != nil {
		t.Fatal(err)
	}
	after := listed(t, a)
	if len(after) != len(keys) || hasKey(after, removed.Marshal()) {
		t.Fatalf("%d keys, removed key listed: %v", len(after), hasKey(after, removed.Marshal()))
	}
}

// After ssh-add -D, only the keys added again are listed.
func TestRemoveAllThenAdd(t *testing.T) {
	n := fixtureNode(t, "all.b64")
	a := New(n, time.Hour)
	defer a.Close()
	if keys := listed(t, a); len(keys) != 6 {
		t.Fatalf("%d keys", len(keys))
	}
	if err := a.RemoveAll(); err != nil {
		t.Fatal(err)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := a.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	keys := listed(t, a)
	pub, _ := ssh.NewPublicKey(priv.Public())
	if len(keys) != 1 || !bytes.Equal(keys[0].Blob, pub.Marshal()) {
		t.Fatalf("listed %d keys, want only the added one", len(keys))
	}

	// A key already on the device comes back when added again.
	e := fixtureEntry(t, ssh.KeyAlgoED25519)
	if err := a.Add(*e.Key); err != nil {
		t.Fatal(err)
	}
	if keys := listed(t, a); len(keys) != 2 {
		t.Fatalf("listed %d keys, want 2", len(keys))
	}

	// Removing it again hides it again.
	id, _ := identity(e.Key)
	pubKey, _ := ssh.ParsePublicKey(id)
	if err := a.Remove(pubKey); err != nil {
		t.Fatal(err)
	}
	if keys := listed(t, a); len(keys) != 1 || hasKey(keys, id) {
		t.Fatalf("listed %d keys after removal", len(keys))
	}
}

func fixtureEntry(t *testing.T, typ string) store.Entry {
	t.Helper()
	for _, b := range blobs(t, fixtureNode(t, "all.b64").data) {
		if e := store.ParseEntry(b); e.Type == typ && e.Key != nil {
			return e
		}
	}
	t.Fatalf("no %s key in the fixture", typ)
	return store.Entry{}
}

func TestRemovedKeysReturnOnExpiry(t *testing.T) {
	n := fixtureNode(t, "all.b64")
	a := New(n, 20*time.Millisecond)
	defer a.Close()
	keys := listed(t, a)
	pub, _ := ssh.ParsePublicKey(keys[0].Blob)
	if err := a.Remove(pub); err != nil {
		t.Fatal(err)
	}
	if err := a.RemoveAll(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "expiry", func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		return !a.loaded
	})
	if after := listed(t, a); len(after) != len(keys) {
		t.Fatalf("%d keys after expiry, want %d", len(after), len(keys))
	}
}

func TestAddRefusesMismatchedKey(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	forged := bytes.Clone(priv)
	copy(forged[32:], other[32:])
	pub, _ := ssh.NewPublicKey(ed25519.PublicKey(forged[32:]))
	for name, key := range map[string]agent.AddedKey{
		"ed25519":     {PrivateKey: forged},
		"certificate": {PrivateKey: forged, Certificate: certFor(t, pub, ssh.CertTimeInfinity)},
	} {
		n := &memNode{}
		_, c := newAgent(t, n, time.Hour)
		if err := c.Add(key); err == nil {
			t.Errorf("%s: mismatched key accepted", name)
		}
		if _, _, sets := n.snapshot(); sets != 0 {
			t.Errorf("%s: device written", name)
		}
	}
}

func certFor(t *testing.T, pub ssh.PublicKey, validBefore uint64) *ssh.Certificate {
	t.Helper()
	_, caKey, _ := ed25519.GenerateKey(rand.Reader)
	ca, err := ssh.NewSignerFromKey(caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{
		Key: pub, CertType: ssh.UserCert, KeyId: "test",
		ValidPrincipals: []string{"alice"}, ValidBefore: validBefore,
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestAddCertificateLifetime(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	pub, _ := ssh.NewPublicKey(priv.Public())
	validBefore := uint64(time.Now().Add(time.Hour).Unix()) //nolint:gosec // positive
	limited := certFor(t, pub, validBefore)
	tests := []struct {
		name     string
		key      agent.AddedKey
		accepted bool
	}{
		{"lifetime past the validity", agent.AddedKey{PrivateKey: priv, Certificate: limited, LifetimeSecs: 3600 + 300}, true},
		{"lifetime equal to the validity", agent.AddedKey{PrivateKey: priv, Certificate: limited, LifetimeSecs: 3600}, true},
		{"lifetime shorter than the validity", agent.AddedKey{PrivateKey: priv, Certificate: limited, LifetimeSecs: 600}, false},
		{"certificate without expiry", agent.AddedKey{
			PrivateKey: priv, Certificate: certFor(t, pub, ssh.CertTimeInfinity), LifetimeSecs: 1 << 31,
		}, false},
		{"plain key", agent.AddedKey{PrivateKey: priv, LifetimeSecs: 3600 + 300}, false},
		{"lifetime and confirmation", agent.AddedKey{
			PrivateKey: priv, Certificate: limited, LifetimeSecs: 3600 + 300, ConfirmBeforeUse: true,
		}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			n := &memNode{}
			_, c := newAgent(t, n, time.Hour)
			err := c.Add(tc.key)
			_, _, sets := n.snapshot()
			if tc.accepted {
				if err != nil || sets != 1 {
					t.Fatalf("refused: %v (%d writes)", err, sets)
				}
				keys, _ := c.List()
				if len(keys) != 1 || !bytes.Equal(keys[0].Blob, limited.Marshal()) {
					t.Fatalf("certificate not usable: %d keys", len(keys))
				}
				return
			}
			if err == nil || sets != 0 {
				t.Fatalf("accepted: %v (%d writes)", err, sets)
			}
		})
	}
}

func TestLifetimeCoversCert(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	cert := &ssh.Certificate{ValidBefore: 1_000_000 + 3600}
	for _, tc := range []struct {
		secs uint32
		want bool
	}{
		{0, false},
		{3600 - uint32(certLifetimeSlack/time.Second) - 1, false},
		{3600 - uint32(certLifetimeSlack/time.Second), true},
		{3600, true},
	} {
		if got := lifetimeCoversCert(agent.AddedKey{Certificate: cert, LifetimeSecs: tc.secs}, now); got != tc.want {
			t.Errorf("lifetime %d: %v, want %v", tc.secs, got, tc.want)
		}
	}
}

func TestServeBoundsConnections(t *testing.T) {
	a := New(&memNode{}, time.Hour)
	defer a.Close()
	type conn struct {
		client net.Conn
		done   chan error
	}
	var conns []conn
	open := func() conn {
		c1, c2 := net.Pipe()
		c := conn{c1, make(chan error, 1)}
		go func() { c.done <- a.Serve(c2) }()
		return c
	}
	closeConn := func(c conn) {
		_ = c.client.Close()
		if err := <-c.done; !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrClosedPipe) {
			t.Errorf("Serve after the client closed: %v", err)
		}
	}
	defer func() {
		for _, c := range conns {
			closeConn(c)
		}
	}()
	for range maxConns {
		conns = append(conns, open())
	}
	waitFor(t, "all connections served", func() bool { return len(a.conns) == maxConns })

	extra := open()
	if err := <-extra.done; !errors.Is(err, errTooManyConns) {
		t.Fatalf("connection over the limit: %v", err)
	}
	if _, err := extra.client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("connection over the limit not closed: %v", err)
	}

	// A slot freed by a closed connection is reused.
	closeConn(conns[0])
	conns[0] = open()
	waitFor(t, "the freed slot reused", func() bool { return len(a.conns) == maxConns })
	keys, err := agent.NewClient(conns[0].client).List()
	if err != nil || len(keys) != 0 {
		t.Fatalf("list on a reused slot: %v, %v", keys, err)
	}
}

func TestServeRequestLimit(t *testing.T) {
	a := New(&memNode{}, time.Hour)
	defer a.Close()
	r := bytes.NewReader(binary.BigEndian.AppendUint32(nil, 256<<10+1))
	err := a.Serve(struct {
		io.Reader
		io.Writer
	}{r, io.Discard})
	if err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("request over 256 KiB: %v", err)
	}
}

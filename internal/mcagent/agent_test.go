package mcagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/raoulh/mc-agent/internal/moolticute"
	"github.com/raoulh/mc-agent/internal/store"
)

const nodeDir = "../store/testdata/legacy/node_data/"

type memNode struct {
	mu     sync.Mutex
	data   string
	found  bool
	getErr error
	setErr error
	gets   int
	sets   int
	// hold, when set, blocks SetDataNode until it is closed, like a prompt
	// on the device.
	hold chan struct{}
	// getHold does the same for GetDataNode, once the read is counted.
	getHold chan struct{}
}

func (m *memNode) GetDataNode(context.Context, string) (string, bool, error) {
	m.mu.Lock()
	m.gets++
	hold := m.getHold
	m.mu.Unlock()
	if hold != nil {
		<-hold
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.data, m.found, m.getErr
}

func (m *memNode) SetDataNode(_ context.Context, _ string, d string) error {
	m.mu.Lock()
	hold := m.hold
	m.mu.Unlock()
	if hold != nil {
		<-hold
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sets++
	if m.setErr != nil {
		return m.setErr
	}
	m.data, m.found = d, true
	return nil
}

func (m *memNode) snapshot() (data string, gets, sets int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.data, m.gets, m.sets
}

func fixtureNode(t *testing.T, name string) *memNode {
	t.Helper()
	b, err := os.ReadFile(nodeDir + name)
	if err != nil {
		t.Fatal(err)
	}
	return &memNode{data: strings.TrimSpace(string(b)), found: true}
}

func serve(t *testing.T, a *Agent) agent.ExtendedAgent {
	t.Helper()
	c1, c2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = a.Serve(c2)
		_ = c2.Close()
	}()
	t.Cleanup(func() {
		_ = c1.Close()
		<-done
		a.Close()
	})
	return agent.NewClient(c1)
}

func newAgent(t *testing.T, n *memNode, ttl time.Duration) (*Agent, agent.ExtendedAgent) {
	a := New(n, ttl)
	return a, serve(t, a)
}

func blobs(t *testing.T, nodeData string) [][]byte {
	t.Helper()
	b, err := store.DecodeNode(nodeData)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestListLoadsLazily(t *testing.T) {
	n := fixtureNode(t, "all.b64")
	_, c := newAgent(t, n, time.Hour)
	if _, gets, _ := n.snapshot(); gets != 0 {
		t.Fatal("device read before the first request")
	}
	keys, err := c.List()
	if err != nil {
		t.Fatal(err)
	}
	var formats []string
	for _, k := range keys {
		formats = append(formats, k.Format)
	}
	// DSA is kept on the device but cannot sign.
	want := "ssh-rsa ssh-rsa ecdsa-sha2-nistp256 ecdsa-sha2-nistp384 ecdsa-sha2-nistp521 ssh-ed25519"
	if got := strings.Join(formats, " "); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if _, err := c.List(); err != nil {
		t.Fatal(err)
	}
	if _, gets, _ := n.snapshot(); gets != 1 {
		t.Fatalf("device read %d times, want 1", gets)
	}
}

func TestListUnreadableDevice(t *testing.T) {
	n := &memNode{getErr: errors.New("device locked")}
	_, c := newAgent(t, n, time.Hour)
	keys, err := c.List()
	if err != nil || len(keys) != 0 {
		t.Fatalf("got %v, %v", keys, err)
	}
	// The next request tries again.
	_, _ = c.List()
	if _, gets, _ := n.snapshot(); gets != 2 {
		t.Fatalf("device read %d times, want 2", gets)
	}
}

func TestSignEveryType(t *testing.T) {
	_, c := newAgent(t, fixtureNode(t, "all.b64"), time.Hour)
	keys, err := c.List()
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("session data")
	for _, k := range keys {
		pub, err := ssh.ParsePublicKey(k.Blob)
		if err != nil {
			t.Fatal(err)
		}
		cases := []struct {
			flags  agent.SignatureFlags
			format string
		}{{0, k.Format}}
		if k.Format == ssh.KeyAlgoRSA {
			cases = append(cases,
				struct {
					flags  agent.SignatureFlags
					format string
				}{agent.SignatureFlagRsaSha256, ssh.KeyAlgoRSASHA256},
				struct {
					flags  agent.SignatureFlags
					format string
				}{agent.SignatureFlagRsaSha512, ssh.KeyAlgoRSASHA512})
		}
		for _, tc := range cases {
			t.Run(fmt.Sprintf("%s/%s", k.Comment, tc.format), func(t *testing.T) {
				sig, err := c.SignWithFlags(pub, data, tc.flags)
				if err != nil {
					t.Fatal(err)
				}
				if sig.Format != tc.format {
					t.Fatalf("format %q, want %q", sig.Format, tc.format)
				}
				if err := pub.Verify(data, sig); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestSignUnknownKey(t *testing.T) {
	_, c := newAgent(t, fixtureNode(t, "all.b64"), time.Hour)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(priv)
	if _, err := c.Sign(s.PublicKey(), []byte("x")); err == nil {
		t.Fatal("signed with a key the agent does not hold")
	}
}

func TestAddPersists(t *testing.T) {
	n := &memNode{}
	_, c := newAgent(t, n, time.Hour)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := c.Add(agent.AddedKey{PrivateKey: priv, Comment: "new key"}); err != nil {
		t.Fatal(err)
	}
	want, err := store.MarshalKey(priv, "new key")
	if err != nil {
		t.Fatal(err)
	}
	data, _, sets := n.snapshot()
	if got := blobs(t, data); sets != 1 || len(got) != 1 || !bytes.Equal(got[0], want) {
		t.Fatalf("device holds %d blobs after %d writes", len(got), sets)
	}
	keys, err := c.List()
	if err != nil || len(keys) != 1 || keys[0].Comment != "new key" {
		t.Fatalf("got %v, %v", keys, err)
	}
	// Adding it again writes nothing.
	if err := c.Add(agent.AddedKey{PrivateKey: priv, Comment: "new key"}); err != nil {
		t.Fatal(err)
	}
	if _, _, sets := n.snapshot(); sets != 1 {
		t.Fatalf("duplicate key written, %d writes", sets)
	}
}

func TestAddKeepsUnusableEntries(t *testing.T) {
	n := fixtureNode(t, "all.b64")
	before := blobs(t, n.data)
	_, c := newAgent(t, n, time.Hour)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := c.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	data, _, _ := n.snapshot()
	after := blobs(t, data)
	if len(after) != len(before)+1 {
		t.Fatalf("%d blobs, want %d", len(after), len(before)+1)
	}
	for i := range before {
		if !bytes.Equal(before[i], after[i]) {
			t.Fatalf("blob %d changed", i)
		}
	}
}

func TestAddRefusedWhenDeviceUnreadable(t *testing.T) {
	n := &memNode{getErr: errors.New("device locked")}
	_, c := newAgent(t, n, time.Hour)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := c.Add(agent.AddedKey{PrivateKey: priv}); err == nil {
		t.Fatal("key added without reading the device")
	}
	if _, _, sets := n.snapshot(); sets != 0 {
		t.Fatal("device overwritten")
	}
}

func TestAddWriteFailure(t *testing.T) {
	n := &memNode{setErr: errors.New("user refused")}
	_, c := newAgent(t, n, time.Hour)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := c.Add(agent.AddedKey{PrivateKey: priv}); err == nil {
		t.Fatal("write failure not reported")
	}
	if keys, _ := c.List(); len(keys) != 0 {
		t.Fatal("key usable although it was not stored")
	}
}

func TestAddRejectsConstraints(t *testing.T) {
	tests := map[string]agent.AddedKey{
		"lifetime": {LifetimeSecs: 60},
		"confirm":  {ConfirmBeforeUse: true},
		"extension": {ConstraintExtensions: []agent.ConstraintExtension{
			{ExtensionName: "restrict-destination-v00@openssh.com", ExtensionDetails: []byte{0, 0, 0, 0}},
		}},
	}
	for name, key := range tests {
		t.Run(name, func(t *testing.T) {
			n := &memNode{}
			_, c := newAgent(t, n, time.Hour)
			_, key.PrivateKey, _ = ed25519.GenerateKey(rand.Reader)
			if err := c.Add(key); err == nil {
				t.Fatal("constraint accepted")
			}
			if _, gets, sets := n.snapshot(); gets != 0 || sets != 0 {
				t.Fatalf("device used for a rejected key: %d reads, %d writes", gets, sets)
			}
		})
	}
}

// A key added from the command line while the agent holds the keys in memory
// must survive an addition through the agent.
func TestAddKeepsExternalChanges(t *testing.T) {
	n := &memNode{}
	_, c := newAgent(t, n, time.Hour)
	_, first, _ := ed25519.GenerateKey(rand.Reader)
	if err := c.Add(agent.AddedKey{PrivateKey: first}); err != nil {
		t.Fatal(err)
	}
	external := fixtureNode(t, "all.b64")
	n.mu.Lock()
	n.data = external.data
	n.mu.Unlock()
	_, second, _ := ed25519.GenerateKey(rand.Reader)
	if err := c.Add(agent.AddedKey{PrivateKey: second}); err != nil {
		t.Fatal(err)
	}
	data, _, _ := n.snapshot()
	before, after := blobs(t, external.data), blobs(t, data)
	if len(after) != len(before)+1 {
		t.Fatalf("%d blobs, want %d", len(after), len(before)+1)
	}
	for i := range before {
		if !bytes.Equal(before[i], after[i]) {
			t.Fatalf("blob %d changed", i)
		}
	}
	keys, err := c.List()
	if err != nil || len(keys) != 7 {
		t.Fatalf("%d keys in memory, want 7 (%v)", len(keys), err)
	}
}

func TestAddAmbiguousDeviceWarns(t *testing.T) {
	n := &memNode{getErr: fmt.Errorf("%w: mini", moolticute.ErrAmbiguous)}
	warn, c := newWarnAgent(t, n)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := c.Add(agent.AddedKey{PrivateKey: priv}); err == nil {
		t.Fatal("key added to a device that may hold keys")
	}
	if _, _, sets := n.snapshot(); sets != 0 {
		t.Fatal("device overwritten")
	}
	if !strings.Contains(warn.String(), "mc-agent add --init") {
		t.Fatalf("warning %q", warn.String())
	}
}

// Keys in memory stay usable while another request waits on the device.
func TestListDuringDevicePrompt(t *testing.T) {
	n := fixtureNode(t, "all.b64")
	a, c := newAgent(t, n, time.Hour)
	if _, err := c.List(); err != nil {
		t.Fatal(err)
	}
	hold := make(chan struct{})
	n.mu.Lock()
	n.hold = hold
	n.mu.Unlock()
	added := make(chan error, 1)
	go func() {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		added <- a.Add(agent.AddedKey{PrivateKey: priv})
	}()
	for {
		a.mu.Lock()
		busy := a.busy
		a.mu.Unlock()
		if busy > 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	keys, err := c.List()
	if err != nil || len(keys) != 6 {
		t.Fatalf("got %d keys, %v", len(keys), err)
	}
	close(hold)
	if err := <-added; err != nil {
		t.Fatal(err)
	}
}

func TestRemoveIsLocal(t *testing.T) {
	n := fixtureNode(t, "all.b64")
	_, c := newAgent(t, n, time.Hour)
	keys, _ := c.List()
	pub, _ := ssh.ParsePublicKey(keys[2].Blob)
	if err := c.Remove(pub); err != nil {
		t.Fatal(err)
	}
	after, _ := c.List()
	if len(after) != len(keys)-1 {
		t.Fatalf("%d keys, want %d", len(after), len(keys)-1)
	}
	if _, _, sets := n.snapshot(); sets != 0 {
		t.Fatal("remove wrote to the device")
	}
	if err := c.Remove(pub); err == nil {
		t.Fatal("removing an absent key succeeded")
	}
}

func TestRemoveAllIsLocal(t *testing.T) {
	n := fixtureNode(t, "all.b64")
	_, c := newAgent(t, n, time.Hour)
	if _, err := c.List(); err != nil {
		t.Fatal(err)
	}
	if err := c.RemoveAll(); err != nil {
		t.Fatal(err)
	}
	if keys, _ := c.List(); len(keys) != 0 {
		t.Fatal("keys left in memory")
	}
	if _, gets, sets := n.snapshot(); gets != 1 || sets != 0 {
		t.Fatalf("%d reads, %d writes, want 1 and 0", gets, sets)
	}
}

func TestKeysExpire(t *testing.T) {
	n := fixtureNode(t, "all.b64")
	a, c := newAgent(t, n, 20*time.Millisecond)
	if keys, _ := c.List(); len(keys) == 0 {
		t.Fatal("no keys")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		a.mu.Lock()
		loaded := a.loaded
		a.mu.Unlock()
		if !loaded {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("keys never forgotten")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if keys, _ := c.List(); len(keys) == 0 {
		t.Fatal("keys not reloaded")
	}
	if _, gets, _ := n.snapshot(); gets != 2 {
		t.Fatalf("device read %d times, want 2", gets)
	}
}

func TestStaleTimerIgnored(t *testing.T) {
	a := New(fixtureNode(t, "all.b64"), time.Hour)
	defer a.Close()
	a.start()
	_ = a.ensureLoaded()
	a.done()
	a.mu.Lock()
	stale := a.gen
	a.mu.Unlock()
	a.start()
	a.done()
	a.expire(stale)
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.loaded {
		t.Fatal("a superseded timer cleared the keys")
	}
}

// The timer starts when a request ends: a long prompt is not inactivity.
func TestNoExpiryDuringRequest(t *testing.T) {
	a := New(fixtureNode(t, "all.b64"), time.Hour)
	defer a.Close()
	a.start()
	_ = a.ensureLoaded()
	a.mu.Lock()
	gen, timer := a.gen, a.timer
	a.mu.Unlock()
	if timer != nil {
		t.Fatal("timer armed before the request ended")
	}
	a.expire(gen)
	a.mu.Lock()
	loaded := a.loaded
	a.mu.Unlock()
	if !loaded {
		t.Fatal("keys forgotten during a request")
	}
	a.done()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.timer == nil {
		t.Fatal("timer not armed after the request")
	}
}

func TestUnsupportedRequests(t *testing.T) {
	_, c := newAgent(t, fixtureNode(t, "all.b64"), time.Hour)
	if err := c.Lock([]byte("pw")); err == nil {
		t.Fatal("lock accepted")
	}
	if err := c.Unlock([]byte("pw")); err == nil {
		t.Fatal("unlock accepted")
	}
	if _, err := c.Extension("query", nil); !errors.Is(err, agent.ErrExtensionUnsupported) {
		t.Fatalf("got %v", err)
	}
}

func TestConcurrentClients(t *testing.T) {
	n := fixtureNode(t, "all.b64")
	a := New(n, time.Millisecond)
	var wg sync.WaitGroup
	for i := range 8 {
		c := serve(t, a)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, priv, _ := ed25519.GenerateKey(rand.Reader)
			for range 20 {
				keys, err := c.List()
				if err != nil {
					t.Error(err)
					return
				}
				if len(keys) > 0 {
					pub, _ := ssh.ParsePublicKey(keys[0].Blob)
					_, _ = c.Sign(pub, []byte("data"))
				}
				if i%4 == 0 {
					_ = c.Add(agent.AddedKey{PrivateKey: priv})
				}
				if i%4 == 1 && len(keys) > 1 {
					pub, _ := ssh.ParsePublicKey(keys[1].Blob)
					_ = c.Remove(pub)
				}
			}
		}()
	}
	wg.Wait()
	data, _, _ := n.snapshot()
	if got := len(blobs(t, data)); got != 7+2 {
		t.Fatalf("device holds %d blobs, want 9", got)
	}
}

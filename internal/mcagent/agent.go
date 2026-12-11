// Package mcagent is an SSH agent whose keys live on a Mooltipass. Keys are
// read from the device on first use and forgotten after a period of inactivity.
package mcagent

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/raoulh/mc-agent/internal/store"
)

var errLockUnsupported = errors.New("agent locking is not supported")

// Agent implements agent.ExtendedAgent.
type Agent struct {
	node store.Node
	ttl  time.Duration
	// warn receives the messages meant for the user, which must not depend
	// on --debug.
	warn io.Writer

	mu      sync.Mutex
	keyring agent.ExtendedAgent
	// entries mirrors the device node, unusable entries included, so that
	// writing it back never drops a key.
	entries []store.Entry
	loaded  bool
	gen     uint64
	timer   *time.Timer
}

var _ agent.ExtendedAgent = (*Agent)(nil)

// New returns an agent backed by node that forgets its keys ttl after the
// last request.
func New(node store.Node, ttl time.Duration) *Agent {
	return &Agent{node: node, ttl: ttl, warn: os.Stderr, keyring: newKeyring()}
}

func newKeyring() agent.ExtendedAgent {
	return agent.NewKeyring().(agent.ExtendedAgent)
}

// maxRequest is the request size limit of agent.ServeAgent.
const maxRequest = 16 << 20

var failureReply = []byte{0, 0, 0, 1, 5}

// Serve handles agent requests on rw until it is closed, then returns io.EOF.
// Requests go one by one to agent.ServeAgent, except the addition of FIDO
// keys: ServeAgent refuses them before calling Add, without telling why.
func (a *Agent) Serve(rw io.ReadWriter) error {
	var length [4]byte
	for {
		if _, err := io.ReadFull(rw, length[:]); err != nil {
			return err
		}
		l := binary.BigEndian.Uint32(length[:])
		if l == 0 || l > maxRequest {
			return fmt.Errorf("agent: bad request size %d", l)
		}
		req := make([]byte, 4+l)
		copy(req, length[:])
		if _, err := io.ReadFull(rw, req[4:]); err != nil {
			return err
		}
		if typ, ok := securityKeyAdd(req[4:]); ok {
			_, _ = fmt.Fprintf(a.warn, "mc-agent: refusing %s key: %v\n", typ, store.ErrSecurityKey)
			if _, err := rw.Write(failureReply); err != nil {
				return err
			}
			continue
		}
		one := struct {
			io.Reader
			io.Writer
		}{bytes.NewReader(req), rw}
		if err := agent.ServeAgent(a, one); !errors.Is(err, io.EOF) {
			return err
		}
	}
}

func securityKeyAdd(req []byte) (string, bool) {
	var head struct {
		Type string `sshtype:"17|25"`
		Rest []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(req, &head) != nil || !store.IsSecurityKey(head.Type) {
		return "", false
	}
	return head.Type, true
}

// Close stops the expiry timer.
func (a *Agent) Close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.gen++
	if a.timer != nil {
		a.timer.Stop()
	}
}

// begin locks the agent, restarts the inactivity timer and loads the keys if
// needed. The returned error is the load error, if any.
func (a *Agent) begin() error {
	a.mu.Lock()
	a.gen++
	gen := a.gen
	if a.timer != nil {
		a.timer.Stop()
	}
	// The generation check makes a timer that fired while we held the lock a no-op.
	a.timer = time.AfterFunc(a.ttl, func() { a.expire(gen) })
	if a.loaded {
		return nil
	}
	return a.load()
}

func (a *Agent) expire(gen uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if gen != a.gen {
		return
	}
	slog.Debug("agent: forgetting keys after inactivity")
	a.reset()
}

func (a *Agent) reset() {
	a.entries = nil
	a.keyring = newKeyring()
	a.loaded = false
}

func (a *Agent) load() error {
	entries, err := store.Load(context.Background(), a.node)
	if err != nil {
		slog.Warn("agent: cannot load keys from the device", "error", err)
		return err
	}
	a.reset()
	a.entries = entries
	for i, e := range entries {
		if e.Key == nil {
			slog.Warn("agent: keeping unusable key from the device", "index", i, "error", e.Err)
			continue
		}
		if err := a.keyring.Add(*e.Key); err != nil {
			slog.Warn("agent: key cannot be used for signing", "index", i, "type", e.Type, "error", err)
		}
	}
	// An empty device is read again on the next request, as keys may have
	// been added from the command line meanwhile.
	a.loaded = len(entries) > 0
	slog.Debug("agent: keys loaded from the device", "count", len(entries))
	return nil
}

// List returns the keys that can sign. A device that cannot be read gives an
// empty list, so that ssh falls back to other methods.
func (a *Agent) List() ([]*agent.Key, error) {
	_ = a.begin()
	defer a.mu.Unlock()
	return a.keyring.List()
}

// Sign signs data with the key matching key.
func (a *Agent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

// SignWithFlags signs data, honouring the rsa-sha2 flags.
func (a *Agent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	_ = a.begin()
	defer a.mu.Unlock()
	return a.keyring.SignWithFlags(key, data, flags)
}

// Signers returns signers for all the usable keys.
func (a *Agent) Signers() ([]ssh.Signer, error) {
	_ = a.begin()
	defer a.mu.Unlock()
	return a.keyring.Signers()
}

// Add stores the key on the device, then makes it usable. A key already
// present is not stored twice.
func (a *Agent) Add(key agent.AddedKey) error {
	if err := a.begin(); err != nil {
		a.mu.Unlock()
		return fmt.Errorf("cannot read the device, not adding the key: %w", err)
	}
	defer a.mu.Unlock()

	blob, err := store.MarshalAddedKey(key)
	if err != nil {
		return err
	}
	entry := store.ParseEntry(blob)
	if entry.Err != nil {
		return entry.Err
	}
	id, err := identity(entry.Key)
	if err != nil {
		return err
	}
	undo, err := keyringKey(key)
	if err != nil {
		return err
	}
	if a.contains(id) {
		// Already on the device; it may have been removed from memory only.
		return a.keyring.Add(key)
	}
	// The keyring rejects constraints it cannot honour: try it before
	// writing to the device, and undo it if the write fails.
	if err := a.keyring.Add(key); err != nil {
		return err
	}
	entries := append(slices.Clone(a.entries), entry)
	if err := store.Save(context.Background(), a.node, entries); err != nil {
		if rerr := a.keyring.Remove(undo); rerr != nil {
			slog.Warn("agent: cannot undo key addition", "error", rerr)
		}
		return fmt.Errorf("cannot store the key on the device: %w", err)
	}
	a.entries = entries
	a.loaded = true
	if store.IsPostQuantum(entry.Type) {
		_, _ = fmt.Fprintln(a.warn, "mc-agent: "+store.PostQuantumWarning)
	}
	return nil
}

// identity is what the device keeps of a key's public part: the certificate
// when the blob holds one, else the public key.
func identity(k *agent.AddedKey) ([]byte, error) {
	if k.Certificate != nil {
		return k.Certificate.Marshal(), nil
	}
	pub, err := store.PublicKey(k.PrivateKey)
	if err != nil {
		return nil, err
	}
	return pub.Marshal(), nil
}

// keyringKey is the public key under which the keyring indexes k.
func keyringKey(k agent.AddedKey) (ssh.PublicKey, error) {
	if k.Certificate != nil {
		return k.Certificate, nil
	}
	return store.PublicKey(k.PrivateKey)
}

func (a *Agent) contains(id []byte) bool {
	for _, e := range a.entries {
		if e.Key == nil {
			continue
		}
		if got, err := identity(e.Key); err == nil && bytes.Equal(got, id) {
			return true
		}
	}
	return false
}

// Remove forgets a key until the next load. The device is left unchanged.
func (a *Agent) Remove(key ssh.PublicKey) error {
	_ = a.begin()
	defer a.mu.Unlock()
	return a.keyring.Remove(key)
}

// RemoveAll erases every key from the device, then from memory.
func (a *Agent) RemoveAll() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := store.Save(context.Background(), a.node, nil); err != nil {
		return fmt.Errorf("cannot erase the keys from the device: %w", err)
	}
	a.reset()
	return nil
}

// Lock is not supported.
func (a *Agent) Lock([]byte) error { return errLockUnsupported }

// Unlock is not supported.
func (a *Agent) Unlock([]byte) error { return errLockUnsupported }

// Extension reports every extension as unsupported.
func (a *Agent) Extension(string, []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}

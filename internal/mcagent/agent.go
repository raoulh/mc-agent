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
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/raoulh/mc-agent/internal/moolticute"
	"github.com/raoulh/mc-agent/internal/store"
)

var errLockUnsupported = errors.New("agent locking is not supported")

// Agent implements agent.ExtendedAgent.
//
// Device I/O can wait minutes for a prompt on the device. It runs under io
// only, so that requests served from memory never wait for it; mu guards the
// in-memory state and is never held during I/O.
type Agent struct {
	node store.Node
	ttl  time.Duration
	// warn receives the messages meant for the user, which must not depend
	// on --debug.
	warn io.Writer

	io sync.Mutex

	mu      sync.Mutex
	keyring agent.ExtendedAgent
	loaded  bool
	gen     uint64
	busy    int
	closed  bool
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
	a.closed = true
	if a.timer != nil {
		a.timer.Stop()
	}
}

// start marks a request in progress: the keys cannot expire until done.
func (a *Agent) start() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.gen++
	a.busy++
	if a.timer != nil {
		a.timer.Stop()
	}
}

// done arms the inactivity timer once the last request in progress ends, so
// that a long device prompt does not count as inactivity.
func (a *Agent) done() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.busy--
	if a.busy > 0 || a.closed {
		return
	}
	gen := a.gen
	// The generation check makes a timer that fired during a request a no-op.
	a.timer = time.AfterFunc(a.ttl, func() { a.expire(gen) })
}

func (a *Agent) expire(gen uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if gen != a.gen || a.busy > 0 {
		return
	}
	slog.Debug("agent: forgetting keys after inactivity")
	a.keyring = newKeyring()
	a.loaded = false
}

// ensureLoaded reads the keys from the device unless they are in memory.
func (a *Agent) ensureLoaded() error {
	a.mu.Lock()
	loaded := a.loaded
	a.mu.Unlock()
	if loaded {
		return nil
	}
	a.io.Lock()
	defer a.io.Unlock()
	a.mu.Lock()
	loaded = a.loaded
	a.mu.Unlock()
	if loaded {
		return nil
	}
	entries, err := a.read()
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.install(entries)
	return nil
}

func (a *Agent) read() ([]store.Entry, error) {
	entries, err := store.Load(context.Background(), a.node)
	if err != nil {
		slog.Warn("agent: cannot load keys from the device", "error", err)
		return nil, err
	}
	slog.Debug("agent: keys loaded from the device", "count", len(entries))
	return entries, nil
}

// install replaces the keys in memory with entries. Called with mu held.
func (a *Agent) install(entries []store.Entry) {
	a.keyring = newKeyring()
	for i, e := range entries {
		if e.Key == nil {
			slog.Warn("agent: skipping unusable key from the device", "index", i, "error", e.Err)
			continue
		}
		if err := a.keyring.Add(*e.Key); err != nil {
			slog.Warn("agent: key cannot be used for signing", "index", i, "type", e.Type, "error", err)
		}
	}
	// An empty device is read again on the next request, as keys may have
	// been added from the command line meanwhile.
	a.loaded = len(entries) > 0
}

// List returns the keys that can sign. A device that cannot be read gives an
// empty list, so that ssh falls back to other methods.
func (a *Agent) List() ([]*agent.Key, error) {
	a.start()
	defer a.done()
	_ = a.ensureLoaded()
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.keyring.List()
}

// Sign signs data with the key matching key.
func (a *Agent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

// SignWithFlags signs data, honouring the rsa-sha2 flags.
func (a *Agent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	a.start()
	defer a.done()
	_ = a.ensureLoaded()
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.keyring.SignWithFlags(key, data, flags)
}

// Signers returns signers for all the usable keys.
func (a *Agent) Signers() ([]ssh.Signer, error) {
	a.start()
	defer a.done()
	_ = a.ensureLoaded()
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.keyring.Signers()
}

var errConstraint = errors.New("key constraints (lifetime, confirmation, extensions) are not supported: " +
	"the key would be stored on the device without them")

// Add stores the key on the device, then makes it usable. The device is read
// again just before writing, so that keys added elsewhere meanwhile are kept;
// a key already there is not stored twice.
func (a *Agent) Add(key agent.AddedKey) error {
	if key.LifetimeSecs != 0 || key.ConfirmBeforeUse || len(key.ConstraintExtensions) > 0 {
		return errConstraint
	}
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
	// The keyring rejects keys it cannot sign with: check before writing.
	if err := newKeyring().Add(key); err != nil {
		return err
	}

	a.start()
	defer a.done()
	a.io.Lock()
	defer a.io.Unlock()
	entries, err := a.read()
	if err != nil {
		if errors.Is(err, moolticute.ErrAmbiguous) {
			_, _ = fmt.Fprintln(a.warn, "mc-agent: not adding the key: the device does not tell whether it already "+
				"holds keys, and writing could erase them. Store the first key with: mc-agent add --init <key>")
		}
		return fmt.Errorf("cannot read the device, not adding the key: %w", err)
	}
	if !contains(entries, id) {
		entries = append(entries, entry)
		if err := store.Save(context.Background(), a.node, entries); err != nil {
			return fmt.Errorf("cannot store the key on the device: %w", err)
		}
		if store.IsPostQuantum(entry.Type) {
			_, _ = fmt.Fprintln(a.warn, "mc-agent: "+store.PostQuantumWarning)
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.install(entries)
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

func contains(entries []store.Entry, id []byte) bool {
	for _, e := range entries {
		if e.Key == nil {
			continue
		}
		if got, err := identity(e.Key); err == nil && bytes.Equal(got, id) {
			return true
		}
	}
	return false
}

// Remove forgets a key until the keys are read again from the device, after
// inactivity. The device is left unchanged.
func (a *Agent) Remove(key ssh.PublicKey) error {
	a.start()
	defer a.done()
	_ = a.ensureLoaded()
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.keyring.Remove(key)
}

// RemoveAll forgets every key, like Remove. Erasing the device from ssh-add
// -D would be too easy to do by mistake.
func (a *Agent) RemoveAll() error {
	a.start()
	defer a.done()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.keyring = newKeyring()
	a.loaded = true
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

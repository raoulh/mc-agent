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
	"math"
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
	// The keys removed by ssh-add -d/-D, by identity, until the keys expire.
	// Installing keys read from the device applies them, so that a read in
	// progress during a removal does not bring the keys back.
	hideAll bool
	hidden  map[string]bool
	shown   map[string]bool

	// conns bounds the connections served at once.
	conns chan struct{}
}

var _ agent.ExtendedAgent = (*Agent)(nil)

// New returns an agent backed by node that forgets its keys ttl after the
// last request.
func New(node store.Node, ttl time.Duration) *Agent {
	return &Agent{
		node: node, ttl: ttl, warn: os.Stderr, keyring: newKeyring(),
		hidden: map[string]bool{}, shown: map[string]bool{},
		conns: make(chan struct{}, maxConns),
	}
}

func newKeyring() agent.ExtendedAgent {
	return agent.NewKeyring().(agent.ExtendedAgent)
}

// maxRequest is well above the largest request a client sends: adding a
// post-quantum certificate takes a few KiB.
const maxRequest = 256 << 10

// maxConns is the number of connections served at once; each one may hold a
// request buffer of maxRequest.
const maxConns = 64

var errTooManyConns = errors.New("agent: too many connections")

var failureReply = []byte{0, 0, 0, 1, 5}

// Serve handles agent requests on rw until it is closed, then returns io.EOF.
// Requests go one by one to agent.ServeAgent, except the addition of FIDO
// keys: ServeAgent refuses them before calling Add, without telling why.
func (a *Agent) Serve(rw io.ReadWriter) error {
	select {
	case a.conns <- struct{}{}:
		defer func() { <-a.conns }()
	default:
		slog.Debug("agent: too many connections, closing one", "max", maxConns)
		if c, ok := rw.(io.Closer); ok {
			_ = c.Close()
		}
		return errTooManyConns
	}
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
	a.hideAll = false
	clear(a.hidden)
	clear(a.shown)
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
			slog.Warn("agent: skipping unusable key from the device", "index", i, "type", e.Type, "error", e.Err)
			continue
		}
		if id, err := identity(e.Key); err == nil && !a.visible(id) {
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

// visible tells whether a key removed by ssh-add is hidden. Called with mu held.
func (a *Agent) visible(id []byte) bool {
	if a.hidden[string(id)] {
		return false
	}
	return !a.hideAll || a.shown[string(id)]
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

var errConstraint = errors.New("key constraints (lifetime, confirmation, extensions) are not supported, " +
	"except a lifetime that outlasts a certificate: the key would be stored on the device without them")

// certLifetimeSlack absorbs the delay between ssh-add computing a lifetime
// and the agent receiving it.
const certLifetimeSlack = 30 * time.Second

// lifetimeCoversCert reports whether the lifetime of key ends no earlier than
// its certificate. ssh-add attaches such a lifetime to every certificate with
// a limited validity; keeping the certificate stored past it extends nothing,
// as it is useless once expired.
func lifetimeCoversCert(key agent.AddedKey, now time.Time) bool {
	cert := key.Certificate
	if key.LifetimeSecs == 0 || cert == nil || cert.ValidBefore == ssh.CertTimeInfinity || cert.ValidBefore > math.MaxInt64 {
		return false
	}
	end := now.Add(time.Duration(key.LifetimeSecs)*time.Second + certLifetimeSlack)
	return !end.Before(time.Unix(int64(cert.ValidBefore), 0))
}

// Add stores the key on the device, then makes it usable. The device is read
// again just before writing, so that keys added elsewhere meanwhile are kept;
// a key already there is not stored twice.
func (a *Agent) Add(key agent.AddedKey) error {
	if key.ConfirmBeforeUse || len(key.ConstraintExtensions) > 0 {
		return errConstraint
	}
	if key.LifetimeSecs != 0 && !lifetimeCoversCert(key, time.Now()) {
		return errConstraint
	}
	key.LifetimeSecs = 0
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
	delete(a.hidden, string(id))
	if a.hideAll {
		a.shown[string(id)] = true
	}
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

// Remove forgets a key until the keys expire after inactivity, or until it is
// added again. The device is left unchanged.
func (a *Agent) Remove(key ssh.PublicKey) error {
	a.start()
	defer a.done()
	_ = a.ensureLoaded()
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.keyring.Remove(key); err != nil {
		return err
	}
	id := string(key.Marshal())
	a.hidden[id] = true
	delete(a.shown, id)
	return nil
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
	a.hideAll = true
	clear(a.hidden)
	clear(a.shown)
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

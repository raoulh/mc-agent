package winpipe

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh/agent"

	"github.com/raoulh/mc-agent/internal/pageant"
)

type keyring struct{ agent.Agent }

func (k keyring) Serve(rw io.ReadWriter) error { return agent.ServeAgent(k.Agent, rw) }

func newKeyring(t *testing.T) keyring {
	t.Helper()
	kr := agent.NewKeyring()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := kr.Add(agent.AddedKey{PrivateKey: priv, Comment: "k"}); err != nil {
		t.Fatal(err)
	}
	return keyring{kr}
}

type fakeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newFakeListener() *fakeListener {
	return &fakeListener{conns: make(chan net.Conn, 4), closed: make(chan struct{})}
}

func (l *fakeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *fakeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *fakeListener) Addr() net.Addr { return &net.UnixAddr{Name: "fake", Net: "unix"} }

func (l *fakeListener) dial() net.Conn {
	a, b := net.Pipe()
	l.conns <- a
	return b
}

func (l *fakeListener) isClosed() bool {
	select {
	case <-l.closed:
		return true
	default:
		return false
	}
}

type fakeWindow struct {
	done   chan struct{}
	once   sync.Once
	closed atomic.Bool
}

func newFakeWindow() *fakeWindow { return &fakeWindow{done: make(chan struct{})} }

func (w *fakeWindow) Wait() error { <-w.done; return nil }

// end simulates a WM_CLOSE from another process.
func (w *fakeWindow) end() { w.once.Do(func() { close(w.done) }) }

func (w *fakeWindow) Close() error {
	w.closed.Store(true)
	w.end()
	return nil
}

type harness struct {
	cfg     Config
	l       *fakeListener
	w       *fakeWindow
	stop    chan struct{}
	warn    bytes.Buffer
	started chan struct{}
	listens atomic.Int32
}

func newHarness(t *testing.T) *harness {
	h := &harness{
		l:       newFakeListener(),
		w:       newFakeWindow(),
		stop:    make(chan struct{}),
		started: make(chan struct{}),
	}
	h.cfg = Config{
		PipeName: DefaultName,
		Listen: func(string) (net.Listener, error) {
			h.listens.Add(1)
			return h.l, nil
		},
		StartPageant: func() (Window, error) { return h.w, nil },
		Agent:        newKeyring(t),
		Warn:         &syncWriter{w: &h.warn},
		Stop:         h.stop,
		Started:      func() { close(h.started) },
	}
	return h
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

func (h *harness) warnings() string {
	w := h.cfg.Warn.(*syncWriter)
	w.mu.Lock()
	defer w.mu.Unlock()
	return h.warn.String()
}

func (h *harness) run() <-chan error {
	done := make(chan error, 1)
	go func() { done <- Run(h.cfg) }()
	return done
}

func wait(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
		return nil
	}
}

func list(t *testing.T, c net.Conn) {
	t.Helper()
	defer func() { _ = c.Close() }()
	keys, err := agent.NewClient(c).List()
	if err != nil || len(keys) != 1 {
		t.Fatalf("List = %v, %v", keys, err)
	}
}

func TestNormalizeName(t *testing.T) {
	for _, tc := range []struct {
		in, want string
	}{
		{DefaultName, DefaultName},
		{"openssh-ssh-agent", DefaultName},
		{`\\.\PIPE\mc-agent`, `\\.\pipe\mc-agent`},
		{"a/b", `\\.\pipe\a/b`},
		{strings.Repeat("a", maxName-len(prefix)), prefix + strings.Repeat("a", maxName-len(prefix))},
		{"", ""},
		{prefix, ""},
		{`\\server\pipe\x`, ""},
		{"//./pipe/x", ""},
		{`a\b`, ""},
		{"a\x00b", ""},
		{"a\nb", ""},
		{strings.Repeat("a", maxName-len(prefix)+1), ""},
	} {
		got, err := NormalizeName(tc.in)
		if (err == nil) != (tc.want != "") || got != tc.want {
			t.Errorf("NormalizeName(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
}

func TestSDDL(t *testing.T) {
	const sid = "S-1-5-21-1-2-3-1001"
	if got := SDDL(sid); got != "D:P(A;;GA;;;"+sid+")" {
		t.Fatalf("SDDL = %q", got)
	}
}

func TestRunServesPipeAndStops(t *testing.T) {
	h := newHarness(t)
	done := h.run()
	<-h.started
	list(t, h.l.dial())
	list(t, h.l.dial())
	close(h.stop)
	if err := wait(t, done); err != nil {
		t.Fatal(err)
	}
	if !h.w.closed.Load() || !h.l.isClosed() {
		t.Fatal("window or pipe left open")
	}
	if w := h.warnings(); w != "" {
		t.Fatalf("unexpected warning %q", w)
	}
}

func TestRunStopClosesOpenConnections(t *testing.T) {
	h := newHarness(t)
	done := h.run()
	<-h.started
	c := h.l.dial()
	defer func() { _ = c.Close() }()
	// A partial request keeps the handler blocked in Read.
	if _, err := c.Write([]byte{0, 0, 0, 9}); err != nil {
		t.Fatal(err)
	}
	close(h.stop)
	if err := wait(t, done); err != nil {
		t.Fatal(err)
	}
}

func TestRunWindowClosedStopsPipe(t *testing.T) {
	h := newHarness(t)
	done := h.run()
	<-h.started
	h.w.end()
	if err := wait(t, done); err != nil {
		t.Fatal(err)
	}
	if !h.l.isClosed() {
		t.Fatal("pipe left open after the window closed")
	}
}

func TestRunPageantAlreadyRunning(t *testing.T) {
	h := newHarness(t)
	h.cfg.StartPageant = func() (Window, error) { return nil, pageant.ErrAlreadyRunning }
	err := wait(t, h.run())
	if !errors.Is(err, pageant.ErrAlreadyRunning) {
		t.Fatalf("Run = %v", err)
	}
	if h.listens.Load() != 0 {
		t.Fatal("pipe started next to another Pageant")
	}
}

func TestRunPipeTaken(t *testing.T) {
	h := newHarness(t)
	h.cfg.Listen = func(string) (net.Listener, error) {
		return nil, fmt.Errorf("%w: Access is denied.", ErrNameTaken)
	}
	done := h.run()
	<-h.started
	w := h.warnings()
	if !strings.Contains(w, DisableServiceHint) || !strings.Contains(w, DefaultName) {
		t.Fatalf("warning lacks the service hint: %q", w)
	}
	close(h.stop)
	if err := wait(t, done); err != nil {
		t.Fatal(err)
	}
	if !h.w.closed.Load() {
		t.Fatal("window left open")
	}
}

func TestRunPipeOnly(t *testing.T) {
	h := newHarness(t)
	h.cfg.StartPageant = func() (Window, error) { return nil, errors.New("no desktop") }
	done := h.run()
	<-h.started
	if !strings.Contains(h.warnings(), "no desktop") {
		t.Fatalf("missing Pageant warning: %q", h.warnings())
	}
	list(t, h.l.dial())
	close(h.stop)
	if err := wait(t, done); err != nil {
		t.Fatal(err)
	}
	if !h.l.isClosed() {
		t.Fatal("pipe left open")
	}
}

func TestRunNoPipe(t *testing.T) {
	h := newHarness(t)
	h.cfg.PipeName = ""
	done := h.run()
	<-h.started
	close(h.stop)
	if err := wait(t, done); err != nil {
		t.Fatal(err)
	}
	if h.listens.Load() != 0 {
		t.Fatal("pipe started with --no-pipe")
	}
}

func TestRunNoFrontend(t *testing.T) {
	for _, pipe := range []string{DefaultName, ""} {
		h := newHarness(t)
		h.cfg.PipeName = pipe
		h.cfg.StartPageant = func() (Window, error) { return nil, errors.New("no desktop") }
		h.cfg.Listen = func(string) (net.Listener, error) { return nil, errors.New("bad pipe") }
		err := wait(t, h.run())
		if !errors.Is(err, ErrNoFrontend) || !strings.Contains(err.Error(), "no desktop") {
			t.Fatalf("pipe %q: Run = %v", pipe, err)
		}
		if pipe != "" && !strings.Contains(err.Error(), "bad pipe") {
			t.Fatalf("pipe error missing: %v", err)
		}
		select {
		case <-h.started:
			t.Fatal("Started called without frontend")
		default:
		}
	}
}

func TestRunPipeFailureKeepsPageant(t *testing.T) {
	h := newHarness(t)
	l := &failingListener{fakeListener: newFakeListener(), fail: make(chan error, 1)}
	h.cfg.Listen = func(string) (net.Listener, error) { return l, nil }
	done := h.run()
	<-h.started
	l.fail <- errors.New("accept broke")
	select {
	case err := <-done:
		t.Fatalf("Run returned %v while the window is up", err)
	case <-time.After(50 * time.Millisecond):
	}
	h.w.end()
	if err := wait(t, done); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.warnings(), "accept broke") {
		t.Fatalf("missing pipe warning: %q", h.warnings())
	}
}

type failingListener struct {
	*fakeListener
	fail chan error
}

func (l *failingListener) Accept() (net.Conn, error) {
	select {
	case err := <-l.fail:
		return nil, err
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

// Package winpipe serves the agent on the named pipe used by Windows OpenSSH,
// next to the Pageant window.
package winpipe

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
)

// DefaultName is the pipe ssh.exe and ssh-add.exe connect to when
// SSH_AUTH_SOCK is not set.
const DefaultName = `\\.\pipe\openssh-ssh-agent`

const (
	prefix = `\\.\pipe\`
	// maxName is the limit of a pipe path, prefix included.
	maxName = 256
)

// ErrNameTaken is returned when another process, usually the Windows
// ssh-agent service, already serves the pipe.
var ErrNameTaken = errors.New("the named pipe is already in use")

// DisableServiceHint is the PowerShell command, run as administrator, that
// frees DefaultName from the Windows ssh-agent service.
const DisableServiceHint = "Stop-Service ssh-agent; Set-Service ssh-agent -StartupType Disabled"

// Handler serves agent requests read from rw until it returns io.EOF, like
// mcagent.Agent.Serve.
type Handler interface {
	Serve(rw io.ReadWriter) error
}

// NormalizeName returns the full path of a local pipe given either as
// `\\.\pipe\NAME` or as NAME alone.
func NormalizeName(name string) (string, error) {
	rest := name
	switch {
	case len(name) >= len(prefix) && strings.EqualFold(name[:len(prefix)], prefix):
		rest = name[len(prefix):]
	case strings.HasPrefix(name, `\\`) || strings.HasPrefix(name, "//"):
		return "", fmt.Errorf("pipe name %q: only local pipes (%sNAME) are supported", name, prefix)
	}
	if rest == "" {
		return "", errors.New("empty pipe name")
	}
	if strings.ContainsRune(rest, '\\') {
		return "", fmt.Errorf("pipe name %q: NAME cannot contain a backslash", name)
	}
	for _, r := range rest {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("pipe name %q has a control character", name)
		}
	}
	full := prefix + rest
	if len(full) > maxName {
		return "", fmt.Errorf("pipe name %q is longer than %d characters", name, maxName)
	}
	return full, nil
}

// SDDL is the security descriptor of the pipe: a protected DACL granting
// access to sid only. ssh.exe and ssh-add.exe run as the user; nothing else
// needs the keys.
func SDDL(sid string) string {
	return "D:P(A;;GA;;;" + sid + ")"
}

// server serves each connection accepted on l with h.
type server struct {
	l     net.Listener
	h     Handler
	wg    sync.WaitGroup
	mu    sync.Mutex
	conns map[net.Conn]struct{}
	done  bool
}

func newServer(l net.Listener, h Handler) *server {
	return &server{l: l, h: h, conns: map[net.Conn]struct{}{}}
}

// serve returns nil once close was called.
func (s *server) serve() error {
	for {
		c, err := s.l.Accept()
		if err != nil {
			s.mu.Lock()
			done := s.done
			s.mu.Unlock()
			if done || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		if !s.track(c) {
			_ = c.Close()
			return nil
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.untrack(c)
			if err := s.h.Serve(c); err != nil && !errors.Is(err, io.EOF) {
				slog.Debug("pipe: connection ended", "error", err)
			}
		}()
	}
}

func (s *server) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *server) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
	_ = c.Close()
}

// close stops accepting, closes open connections and waits for their
// handlers to return.
func (s *server) close() error {
	s.mu.Lock()
	s.done = true
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	err := s.l.Close()
	s.wg.Wait()
	if errors.Is(err, net.ErrClosed) {
		err = nil
	}
	return err
}

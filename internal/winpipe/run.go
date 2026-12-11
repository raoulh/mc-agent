package winpipe

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"

	"github.com/raoulh/mc-agent/internal/pageant"
)

// ErrNoFrontend is returned when neither the Pageant window nor the pipe
// could be started.
var ErrNoFrontend = errors.New("neither the Pageant window nor the named pipe could be started")

// Window is a running Pageant window.
type Window interface {
	Wait() error
	Close() error
}

// Config describes the frontends Run starts. Listen and StartPageant are
// injected so the choice logic can be tested anywhere.
type Config struct {
	// PipeName is the full pipe path; empty disables the pipe.
	PipeName     string
	Listen       func(name string) (net.Listener, error)
	StartPageant func() (Window, error)
	Agent        Handler
	// Warn receives the messages meant for the user.
	Warn io.Writer
	// Stop ends Run when closed.
	Stop <-chan struct{}
	// Started, if set, is called once the frontends are up.
	Started func()
}

// Run starts the Pageant window and the named pipe, serves the agent on
// both, and stops them when Stop is closed or the window is closed. It
// returns pageant.ErrAlreadyRunning without starting anything if another
// Pageant exists, and an error wrapping ErrNoFrontend if nothing could be
// started.
func Run(c Config) error {
	warn := func(format string, args ...any) {
		msg := fmt.Sprintf(format, args...)
		if c.Warn == nil {
			slog.Warn(msg)
			return
		}
		_, _ = fmt.Fprintln(c.Warn, "mc-agent: "+msg)
	}

	win, winErr := c.StartPageant()
	if errors.Is(winErr, pageant.ErrAlreadyRunning) {
		return winErr
	}
	if winErr != nil {
		win = nil
		warn("Pageant window unavailable, PuTTY clients will not see the agent: %v", winErr)
	}

	var srv *server
	var pipeErr error
	if c.PipeName != "" {
		var l net.Listener
		l, pipeErr = c.Listen(c.PipeName)
		switch {
		case errors.Is(pipeErr, ErrNameTaken):
			warn("%s is already served by another agent, probably the Windows ssh-agent service; "+
				"OpenSSH clients will not use mc-agent. To disable that service, run in an administrator PowerShell: %s",
				c.PipeName, DisableServiceHint)
		case pipeErr != nil:
			warn("cannot listen on %s: %v", c.PipeName, pipeErr)
		default:
			srv = newServer(l, c.Agent)
		}
	}

	if win == nil && srv == nil {
		if c.PipeName == "" {
			return fmt.Errorf("%w: Pageant: %w (named pipe disabled)", ErrNoFrontend, winErr)
		}
		return fmt.Errorf("%w: Pageant: %w; named pipe: %w", ErrNoFrontend, winErr, pipeErr)
	}
	if c.Started != nil {
		c.Started()
	}

	var winDone, pipeDone chan error
	if win != nil {
		winDone = make(chan error, 1)
		go func() { winDone <- win.Wait() }()
	}
	if srv != nil {
		pipeDone = make(chan error, 1)
		go func() { pipeDone <- srv.serve() }()
	}

	var err error
wait:
	for {
		select {
		case <-c.Stop:
			break wait
		case err = <-winDone:
			// Moolticute stops the agent by closing its windows.
			slog.Debug("pageant window closed", "error", err)
			break wait
		case err = <-pipeDone:
			pipeDone = nil
			if winDone == nil {
				break wait
			}
			if err != nil {
				warn("named pipe stopped, only the Pageant window is served: %v", err)
			}
		}
	}

	if win != nil {
		if cerr := win.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}
	if srv != nil {
		if cerr := srv.close(); cerr != nil && err == nil {
			err = cerr
		}
	}
	return err
}

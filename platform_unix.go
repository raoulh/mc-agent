//go:build !windows

package main

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	cli "github.com/jawher/mow.cli"

	"github.com/raoulh/mc-agent/internal/mcagent"
)

const longHelpText = `SSH agent that uses moolticute to store/load your keys

An easy way to setup is to enable the "Autostart SSH Agent" setting in the Moolticute app, and set
the "Moolticute SSH Arguments" to something like:

  --address /tmp/mc-agent.socket

After which mc-agent will be automatically used if the following is added to .bashrc (or similar):

  export SSH_AUTH_SOCK=/tmp/mc-agent.socket

For more information: https://github.com/raoulh/mc-agent/blob/master/docs/mc-agent.md`

var (
	sockPath *string
	noFork   *bool
)

func setupPlatformOpts(app *cli.Cli) {
	app.Spec += "[-a][-n]"

	sockPath = app.StringOpt("a address", "", "Bind to this socket address")
	noFork = app.BoolOpt("n no-fork", false, "Do not fork in background, use this with systemd")
}

func runAgent(a *mcagent.Agent) error {
	if *sockPath == "" {
		dir, err := os.MkdirTemp("/tmp", "moolticute-ssh-agent")
		if err != nil {
			return err
		}
		*sockPath = dir + "/agent.sock"
	}

	if !*noFork {
		exe, err := os.Executable()
		if err != nil {
			exe = os.Args[0]
		}
		args := append(os.Args[1:], "--no-fork", "--address="+*sockPath)
		//nolint:gosec // G204: re-executes this binary with its own arguments
		if err := exec.Command(exe, args...).Start(); err != nil {
			return fmt.Errorf("cannot start the agent in background: %w", err)
		}
		echoSocket(*sockPath)
		return nil
	}

	slog.Debug("starting Moolticute SSH agent", "socket", *sockPath)

	l, err := net.Listen("unix", *sockPath)
	if err != nil {
		return fmt.Errorf("listen error: %w", err)
	}

	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc, os.Interrupt, syscall.SIGTERM)
	go func() {
		sig := <-sigc
		fmt.Printf("Caught signal %s: shutting down.\n", sig)
		// Closing the listener also unlinks the socket.
		_ = l.Close()
		os.Exit(0)
	}()

	echoSocket(*sockPath)

	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("accept error: %w", err)
		}
		go func() {
			defer c.Close()
			if err := a.Serve(c); !errors.Is(err, io.EOF) {
				slog.Debug("agent connection closed", "error", err)
			}
		}()
	}
}

func echoSocket(p string) {
	fmt.Printf("SSH_AUTH_SOCK=%s; export SSH_AUTH_SOCK;\n", p)
}

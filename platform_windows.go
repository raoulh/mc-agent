//go:build windows

package main

import (
	"errors"
	"log/slog"

	cli "github.com/jawher/mow.cli"

	"github.com/raoulh/mc-agent/internal/mcagent"
	"github.com/raoulh/mc-agent/internal/pageant"
)

const longHelpText = `SSH agent that uses moolticute to store/load your keys and emulates the PuTTY
agent.

An easy way to setup is to enable the "Autostart SSH Agent" setting in the Moolticute app.

For more information: https://github.com/raoulh/mc-agent/blob/master/docs/mc-agent.md`

func setupPlatformOpts(*cli.Cli) {}

// Failing to start Pageant has always exited with status 0.
func runAgent(a *mcagent.Agent) error {
	slog.Debug("starting Moolticute Pageant")
	err := pageant.Run(a)
	if errors.Is(err, pageant.ErrAlreadyRunning) {
		slog.Debug("a Pageant is already running, aborting")
		return nil
	}
	if err != nil {
		slog.Debug("cannot run Pageant", "error", err)
	}
	return nil
}

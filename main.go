package main

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	cli "github.com/jawher/mow.cli"

	"github.com/raoulh/mc-agent/internal/mcagent"
	"github.com/raoulh/mc-agent/internal/moolticute"
)

// Set at link time by the release build.
var version = "dev"

const charAbort = "✘"

var (
	timeoutClearKeys = duration(15 * time.Minute)
	mcURL            *string
	debugOpt         *bool
	outputProgress   *bool
)

type duration time.Duration

func (d *duration) Set(v string) error {
	parsed, err := time.ParseDuration(v)
	if err != nil {
		return err
	}
	*d = duration(parsed)
	return nil
}

func (d *duration) String() string {
	return time.Duration(*d).String()
}

func exit(err error, code int) {
	fmt.Fprintln(os.Stderr, charAbort, err)
	cli.Exit(code)
}

func main() {
	app := cli.App("mc-agent", longHelpText)
	app.Version("version", "mc-agent "+version)

	app.Spec = "[-d][-m][--debug][-p]"

	app.VarOpt("d duration", &timeoutClearKeys, "How long you want the agent to keep keys into memory (default to 15min)")
	mcURL = app.StringOpt("m moolticute_url", moolticute.DefaultURL, "Use a different url for connecting to moolticute")
	debugOpt = app.BoolOpt("debug", false, "Add debug log to stdout")
	outputProgress = app.BoolOpt("p output_progress", false, "Used by moolticute GUI")

	setupPlatformOpts(app)

	app.Command("public", "List public key parameters of all identities", func(cmd *cli.Cmd) {
		var (
			listFingerprints = cmd.BoolOpt("l", false, "List fingerprints of all identities instead of public keys")
			keyNumber        = cmd.IntArg("KEYNUM", -1, "Select which key to output, default displays all keys")
		)

		cmd.Spec = "[KEYNUM] [OPTIONS]"

		cmd.Action = func() {
			setupLogger()
			if *listFingerprints {
				listKeysCommand(os.Stdout, newClient(), listPubFinger, *keyNumber)
			} else {
				listKeysCommand(os.Stdout, newClient(), listPublicKeys, *keyNumber)
			}
		}
	})

	app.Command("private", "Print the private key in PEM format", func(cmd *cli.Cmd) {
		keyNumber := cmd.IntArg("KEYNUM", 0, "Select which key to output")

		cmd.Spec = "[KEYNUM]"

		cmd.Action = func() {
			setupLogger()
			listKeysCommand(os.Stdout, newClient(), listPrivKey, *keyNumber)
		}
	})

	app.Command("delete", "Remove and delete a key from the device", func(cmd *cli.Cmd) {
		var (
			keyNumber = cmd.IntArg("KEYNUM", 0, "Select which key to delete")
			allKeys   = cmd.BoolOpt("a all", false, "Remove all keys")
		)

		cmd.Spec = "KEYNUM | --all"

		cmd.Action = func() {
			setupLogger()
			if *allKeys {
				*keyNumber = -1
			}
			delKeysCommand(os.Stdout, newClient(), *keyNumber)
		}
	})

	app.Command("add", "Add one or more keys into the keychain", func(cmd *cli.Cmd) {
		keysFilename := cmd.Strings(cli.StringsArg{
			Name: "KEY",
			Desc: "Private keys to import into the device",
		})

		cmd.Spec = "KEY..."

		cmd.Action = func() {
			setupLogger()
			addKeysCommand(os.Stdout, newClient(), *keysFilename)
		}
	})

	app.Command("cli", "CLI API to play with keys from within the moolticute GUI", func(cmd *cli.Cmd) {
		var (
			keyNumber   = cmd.IntOpt("num", 0, "Select which key to use")
			cliAction   = cmd.StringOpt("c cli_action", "", "CLI API to play with keys from within the moolticute GUI")
			keyFilename = cmd.StringOpt("key", "", "Private key to import into the device")
		)

		cmd.Action = func() {
			setupLogger()
			doCliAction(os.Stdout, newClient(), *cliAction, *keyNumber, []string{*keyFilename})
		}
	})

	app.Action = func() {
		setupLogger()
		a := mcagent.New(newClient(), time.Duration(timeoutClearKeys))
		defer a.Close()
		if err := runAgent(a); err != nil {
			exit(err, 1)
		}
	}

	if err := app.Run(os.Args); err != nil {
		exit(err, 1)
	}
}

func newClient() *moolticute.Client {
	c := &moolticute.Client{URL: *mcURL}
	if *outputProgress {
		c.Progress = os.Stdout
	}
	return c
}

// Logs go to stderr: stdout is read by the Moolticute GUI and by shells
// evaluating the agent's output.
func setupLogger() {
	if !*debugOpt {
		slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
		return
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug})))
}

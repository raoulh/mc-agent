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
	requestTimeout   = duration(3 * time.Minute)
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

// fail exits with the code of err; the command already printed the message.
func fail(err error) {
	if err != nil {
		cli.Exit(exitCode(err))
	}
}

// versionRequested accepts --version anywhere, where mow.cli only honours it
// first and prints it on stderr.
func versionRequested(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "--version" {
			return true
		}
	}
	return false
}

func main() {
	if versionRequested(os.Args[1:]) {
		fmt.Println("mc-agent " + version)
		return
	}

	app := cli.App("mc-agent", longHelpText)
	app.Version("version", "mc-agent "+version)

	app.Spec = "[-d][-m][--debug][-p][--timeout]"

	app.VarOpt("d duration", &timeoutClearKeys, "How long you want the agent to keep keys into memory (default to 15min)")
	mcURL = app.StringOpt("m moolticute_url", moolticute.DefaultURL, "Use a different url for connecting to moolticute")
	debugOpt = app.BoolOpt("debug", false, "Add debug logs to stderr, or to --log-file on Unix")
	outputProgress = app.BoolOpt("p output_progress", false, "Print the device progress for the Moolticute GUI (cli command only)")
	app.VarOpt("timeout", &requestTimeout, "How long to wait for Moolticute and the device, approval on the device included (default to 3min)")

	setupPlatformOpts(app)

	app.Command("public", "List public key parameters of all identities", func(cmd *cli.Cmd) {
		var (
			listFingerprints = cmd.BoolOpt("l", false, "List fingerprints of all identities instead of public keys")
			keyNumber        = cmd.IntArg("KEYNUM", -1, "Select which key to output, default displays all keys")
		)

		cmd.Spec = "[KEYNUM] [OPTIONS]"

		cmd.Action = func() {
			setupLogger()
			action := listPublicKeys
			if *listFingerprints {
				action = listPubFinger
			}
			fail(listKeysCommand(os.Stdout, os.Stderr, newClient(false), action, *keyNumber))
		}
	})

	app.Command("private", "Print the private key in PEM format", func(cmd *cli.Cmd) {
		keyNumber := cmd.IntArg("KEYNUM", 0, "Select which key to output")

		cmd.Spec = "[KEYNUM]"

		cmd.Action = func() {
			setupLogger()
			fail(listKeysCommand(os.Stdout, os.Stderr, newClient(false), listPrivKey, *keyNumber))
		}
	})

	app.Command("delete", "Remove and delete a key from the device", func(cmd *cli.Cmd) {
		var (
			keyNumber = cmd.IntArg("KEYNUM", 0, "Select which key to delete, -1 for all")
			allKeys   = cmd.BoolOpt("a all", false, "Remove all keys")
			yes       = cmd.BoolOpt("y yes", false, "Remove all keys without asking for a confirmation")
		)

		cmd.Spec = "[--yes] (KEYNUM | --all)"

		cmd.Action = func() {
			setupLogger()
			if *allKeys {
				*keyNumber = -1
			}
			opts := delOpts{yes: *yes}
			if haveTerminal() {
				opts.confirm = askTerminal
			}
			fail(delKeysCommand(os.Stdout, os.Stderr, newClient(false), *keyNumber, opts))
		}
	})

	app.Command("add", "Add one or more keys into the keychain", func(cmd *cli.Cmd) {
		keysFilename := cmd.Strings(cli.StringsArg{
			Name: "KEY",
			Desc: "Private keys to import into the device",
		})
		initDevice := cmd.BoolOpt("init", false, "The device holds no SSH keys yet: store the keys even if Moolticute cannot tell whether it is empty")

		cmd.Spec = "[--init] KEY..."

		cmd.Action = func() {
			setupLogger()
			fail(addKeysCommand(os.Stdout, os.Stderr, newClient(false), *keysFilename, addOpts{init: *initDevice, confirm: confirmInit}))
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
			fail(doCliAction(os.Stdout, os.Stderr, newClient(*outputProgress), *cliAction, *keyNumber, []string{*keyFilename}))
		}
	})

	app.Action = func() {
		setupLogger()
		a := mcagent.New(newClient(false), time.Duration(timeoutClearKeys))
		defer a.Close()
		if err := runAgent(a); err != nil {
			exit(err, exitCode(err))
		}
	}

	if err := app.Run(os.Args); err != nil {
		exit(err, 1)
	}
}

// progress is only honoured by the cli command: elsewhere stdout carries the
// result, which the progress lines would mix with.
func newClient(progress bool) *moolticute.Client {
	c := &moolticute.Client{URL: *mcURL, Timeout: time.Duration(requestTimeout)}
	if progress {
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

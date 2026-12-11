package keyfile

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"os/signal"

	"golang.org/x/term"
)

// ErrNoTerminal is returned when a key needs a passphrase and no terminal can
// ask for it, e.g. when the Moolticute GUI runs the CLI.
var ErrNoTerminal = errors.New("encrypted key: passphrase required, add it from a terminal with mc-agent add")

// ErrBadPassphrase is returned after maxAttempts wrong passphrases.
var ErrBadPassphrase = errors.New("incorrect passphrase")

const maxAttempts = 3

// AskFunc shows prompt and returns the passphrase typed without echo.
type AskFunc func(prompt string) ([]byte, error)

// withPassphrase calls try with each passphrase given, up to maxAttempts.
// try reports a wrong passphrase with x509.IncorrectPasswordError.
func withPassphrase(label string, ask AskFunc, try func(pass []byte) (any, error)) (any, error) {
	prompt := fmt.Sprintf("Enter passphrase for %s: ", label)
	for range maxAttempts {
		pass, err := ask(prompt)
		if err != nil {
			return nil, err
		}
		var priv any
		if len(pass) == 0 {
			// OpenSSH rejects an empty passphrase before trying any key.
			err = x509.IncorrectPasswordError
		} else {
			priv, err = try(pass)
		}
		clear(pass)
		if err == nil {
			return priv, nil
		}
		if !isBadPassphrase(err) {
			return nil, err
		}
		prompt = fmt.Sprintf("Bad passphrase, try again for %s: ", label)
	}
	return nil, ErrBadPassphrase
}

// terminalAsk reads from the controlling terminal rather than stdin, which
// the caller may use for something else. It refuses to run when stdin is not
// a terminal: a GUI that spawns the CLI must get an error, not a prompt
// nobody sees on the terminal it was itself started from.
func terminalAsk(prompt string) ([]byte, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) { //nolint:gosec // file descriptors fit in an int
		return nil, ErrNoTerminal
	}
	in, out, err := openTerminal()
	if err != nil {
		return nil, ErrNoTerminal
	}
	defer in.Close() //nolint:errcheck // read-only terminal handle
	if out != in {
		defer out.Close() //nolint:errcheck // terminal output handle
	}
	fd := int(in.Fd()) //nolint:gosec // file descriptors fit in an int

	// ReadPassword leaves ISIG on: Ctrl-C would kill the process with the
	// terminal still in no-echo mode.
	if state, err := term.GetState(fd); err == nil {
		defer onInterrupt(func() {
			_ = term.Restore(fd, state)
			_, _ = fmt.Fprintln(out)
			os.Exit(130)
		})()
	}

	if _, err := fmt.Fprint(out, prompt); err != nil {
		return nil, err
	}
	pass, err := term.ReadPassword(fd)
	_, _ = fmt.Fprintln(out)
	return pass, err
}

// onInterrupt runs f on the first interrupt until stop is called. stop waits
// for the watcher to exit, so prompting many times leaks no goroutine.
func onInterrupt(f func()) (stop func()) {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	done, exited := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(exited)
		select {
		case <-sig:
			f()
		case <-done:
		}
	}()
	return func() {
		signal.Stop(sig)
		close(done)
		<-exited
	}
}

func isBadPassphrase(err error) bool {
	return errors.Is(err, x509.IncorrectPasswordError)
}

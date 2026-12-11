package main

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"github.com/raoulh/mc-agent/internal/keyfile"
	"github.com/raoulh/mc-agent/internal/moolticute"
	"github.com/raoulh/mc-agent/internal/store"
)

type errorJSON struct {
	Error        bool   `json:"error"`
	ErrorMessage string `json:"error_message,omitempty"`
}

func jsonError(msg string) string {
	js, _ := json.Marshal(errorJSON{Error: true, ErrorMessage: msg})
	return string(js)
}

// jsonKey is read by the Moolticute GUI: field names are part of the contract.
type jsonKey struct {
	PublicKey   string
	PrivateKey  string
	Fingerprint string
}

// errorCollector prints one error per line.
type errorCollector []error

func (c *errorCollector) collect(err error) { *c = append(*c, err) }

func (c errorCollector) Error() string {
	var b strings.Builder
	for _, err := range c {
		b.WriteString(err.Error())
		b.WriteByte('\n')
	}
	return b.String()
}

func (c errorCollector) Unwrap() []error { return c }

// Exit codes of every command; the Moolticute GUI and scripts rely on them.
const (
	exitOK          = 0
	exitError       = 1
	exitUsage       = 2
	exitUnreachable = 3
	exitNotReady    = 4
	exitRefused     = 5
	exitTimeout     = 6
)

var errUsage = errors.New("usage")

func exitCode(err error) int {
	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, errUsage):
		return exitUsage
	case errors.Is(err, context.DeadlineExceeded):
		return exitTimeout
	case errors.Is(err, moolticute.ErrUnreachable):
		return exitUnreachable
	case errors.Is(err, moolticute.ErrNotReady):
		return exitNotReady
	// An ambiguous read only reaches here when a write was asked for.
	case errors.Is(err, moolticute.ErrRefused), errors.Is(err, moolticute.ErrAmbiguous):
		return exitRefused
	}
	return exitError
}

// keyList holds the device entries; only those with a parsed key are numbered.
type keyList []store.Entry

func (l keyList) usable() []store.Entry {
	var out []store.Entry
	for _, e := range l {
		if e.Key != nil {
			out = append(out, e)
		}
	}
	return out
}

// remove drops the n-th usable entry, keeping every other entry in place.
func (l keyList) remove(n int) keyList {
	for i, e := range l {
		if e.Key == nil {
			continue
		}
		if n == 0 {
			return slices.Delete(slices.Clone(l), i, i+1)
		}
		n--
	}
	return l
}

func loadKeys(node store.Node) (keyList, error) {
	entries, err := store.Load(context.Background(), node)
	if err != nil {
		return nil, err
	}
	for i, e := range entries {
		if e.Key == nil {
			slog.Warn("cannot read key from the device", "index", i, "type", e.Type, "error", e.Err)
		}
	}
	slog.Debug("keys loaded from the device", "count", len(entries))
	return entries, nil
}

func toJSON(l keyList) ([]jsonKey, error) {
	out := make([]jsonKey, 0)
	for i, e := range l.usable() {
		pub, err := store.AgentKey(e.Key)
		if err != nil {
			return out, fmt.Errorf("Failed to get pub key for key #%d: %w", i, err)
		}
		block, err := keyfile.PEM(e.Key.PrivateKey, e.Key.Comment)
		if err != nil {
			slog.Warn("cannot encode private key", "index", i, "error", err)
			continue
		}
		out = append(out, jsonKey{
			PublicKey:   pub.String(),
			Fingerprint: store.Fingerprint(pub) + " " + pub.Comment + " (" + pub.Format + ")",
			PrivateKey:  string(pem.EncodeToMemory(block)),
		})
	}
	return out, nil
}

// listKeys shows an ambiguous read as an empty device, with a warning:
// listing cannot erase anything. Any other failure is an error.
func listKeys(errOut io.Writer, node store.Node) ([]jsonKey, error) {
	l, err := loadKeys(node)
	if errors.Is(err, moolticute.ErrAmbiguous) {
		fmt.Fprintln(errOut, "Warning: no keys listed,", err)
		err = nil
	}
	if err != nil {
		return nil, err
	}
	return toJSON(l)
}

func marshalJSON(keys []jsonKey) string {
	j, _ := json.Marshal(keys) //nolint:gosec // G117: the GUI reads the private keys from this JSON
	return string(j)
}

// doCliAction prints exactly one JSON line on out: the GUI parses it.
// The GUI cannot confirm a first write, so an ambiguous device is refused.
func doCliAction(out, errOut io.Writer, node store.Node, action string, keyNum int, filenames []string) error {
	slog.Debug("CLI action", "action", action)
	var jsonData string
	var err error

	switch action {
	case "list":
		var keys []jsonKey
		if keys, err = listKeys(errOut, node); err != nil {
			jsonData = jsonError(fmt.Sprintf("Failed to list: %v", err))
		} else {
			jsonData = marshalJSON(keys)
		}
	case "delete":
		var l keyList
		l, err = delKeys(node, keyNum)
		jsonData, err = keysOrError(l, err, "Failed to delete key: %v")
	case "add":
		var l keyList
		var warnings []error
		l, warnings, err = addKeys(errOut, node, filenames, addOpts{})
		printWarnings(errOut, warnings)
		jsonData, err = keysOrError(l, err, "Failed to add key:\n%v")
	default:
		err = fmt.Errorf("%w: unknown cli action %q", errUsage, action)
		jsonData = jsonError(err.Error())
	}

	fmt.Fprintln(out, jsonData)
	return err
}

func keysOrError(l keyList, err error, format string) (string, error) {
	if err != nil {
		return jsonError(fmt.Sprintf(format, err)), err
	}
	keys, err := toJSON(l)
	if err != nil {
		return jsonError(fmt.Sprintf("Failed to parse key: %v", err)), err
	}
	return marshalJSON(keys), nil
}

type listAction int

const (
	listPublicKeys listAction = iota
	listPubFinger
	listPrivKey
)

func listKeysCommand(out, errOut io.Writer, node store.Node, action listAction, keyNum int) error {
	keys, err := listKeys(errOut, node)
	if err != nil {
		fmt.Fprintln(errOut, "Error:", err)
		return err
	}

	if keyNum >= len(keys) {
		err := fmt.Errorf("%d is out of range. Only %d keys available.", keyNum, len(keys))
		fmt.Fprintln(errOut, "Error:", err)
		return err
	}

	if len(keys) == 0 {
		fmt.Fprintln(out, "No keys.")
		return nil
	}

	field := func(k jsonKey) string {
		switch action {
		case listPubFinger:
			return k.Fingerprint
		case listPrivKey:
			return k.PrivateKey
		}
		return k.PublicKey
	}

	if keyNum >= 0 {
		fmt.Fprintf(out, "%s\n", field(keys[keyNum]))
		return nil
	}
	for i, k := range keys {
		if action == listPrivKey {
			fmt.Fprintf(out, "Private key %d:\n%s\n", i, k.PrivateKey)
		} else {
			fmt.Fprintf(out, "[%d]: %s\n", i, field(k))
		}
	}
	return nil
}

func delKeysCommand(out, errOut io.Writer, node store.Node, keyNum int) error {
	if _, err := delKeys(node, keyNum); err != nil {
		fmt.Fprintln(errOut, "Failed to delete key:", err)
		return err
	}
	fmt.Fprintln(out, "Key deleted successfully")
	return nil
}

// delKeys removes the keyNum-th key, or every key when keyNum is negative,
// and returns the keys left on the device. Erasing every key needs no read:
// nothing on the device is meant to survive it.
func delKeys(node store.Node, keyNum int) (keyList, error) {
	ctx := context.Background()
	if keyNum < 0 {
		if err := store.Save(ctx, node, nil); err != nil {
			return nil, fmt.Errorf("Failed to remove all keys: %w", err)
		}
		return nil, nil
	}

	l, err := loadKeys(node)
	if err != nil {
		return nil, fmt.Errorf("Failed to load keys from Moolticute: %w\n", err)
	}
	if n := len(l.usable()); keyNum >= n {
		return l, fmt.Errorf("Error: %d is out of range. Only %d keys available.", keyNum, n)
	}
	l = l.remove(keyNum)
	if err := store.Save(ctx, node, l); err != nil {
		return l, fmt.Errorf("Failed to remove key from moolticute: %w", err)
	}
	return l, nil
}

func addKeysCommand(out, errOut io.Writer, node store.Node, filenames []string, opts addOpts) error {
	_, warnings, err := addKeys(errOut, node, filenames, opts)
	if err != nil {
		fmt.Fprintf(errOut, "Errors collected:\n%s\n", strings.TrimSuffix(err.Error(), "\n"))
		return err
	}
	printWarnings(errOut, warnings)
	fmt.Fprintln(out, "Key added successfully")
	return nil
}

func printWarnings(w io.Writer, warnings []error) {
	for _, err := range warnings {
		fmt.Fprintln(w, "Warning:", err)
	}
}

// addOpts decides what to do when Moolticute cannot tell whether the device
// holds keys: writing then replaces whatever it may hold.
type addOpts struct {
	// init: the user states that the device holds no SSH keys yet.
	init bool
	// confirm asks the user; nil refuses.
	confirm func(prompt string) bool
}

const initPrompt = `Moolticute cannot tell whether the device already holds SSH keys.
If it does, adding now erases them: only the keys added now would be kept.
Answer yes only if the device holds no SSH keys yet. Continue? [y/N] `

func (o addOpts) mayInit() bool {
	return o.init || (o.confirm != nil && o.confirm(initPrompt))
}

// confirmInit asks on the terminal. Without one there is nobody to answer,
// which counts as no.
var confirmInit = func(prompt string) bool {
	if !term.IsTerminal(int(os.Stdin.Fd())) { //nolint:gosec // file descriptors fit in an int
		return false
	}
	return askYesNo(os.Stdin, os.Stderr, prompt)
}

func askYesNo(in io.Reader, out io.Writer, prompt string) bool {
	fmt.Fprint(out, prompt)
	line, _ := bufio.NewReader(in).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	}
	return false
}

type newKey struct {
	priv     any
	comment  string
	pub      ssh.PublicKey
	filename string
}

func fingerprint(pub ssh.PublicKey) string {
	return ssh.FingerprintSHA256(pub)
}

// addKeys stores the keys of the given files on the device. A skipped file
// is a warning when other keys were stored, and part of the error otherwise.
func addKeys(errOut io.Writer, node store.Node, filenames []string, opts addOpts) (keyList, []error, error) {
	var errs errorCollector
	var keys []newKey

	for _, f := range filenames {
		data, err := os.ReadFile(f) //nolint:gosec // the user names the key files to add
		if err != nil {
			errs.collect(fmt.Errorf("[%s] Failed to read file, %w", f, err))
			continue
		}
		pubData, _ := os.ReadFile(f + ".pub") //nolint:gosec // same file, .pub suffix
		priv, comment, err := keyfile.Parse(data, pubData)
		if err != nil {
			errs.collect(fmt.Errorf("[%s] Failed to parse, %w", f, err))
			continue
		}
		pub, err := store.PublicKey(priv)
		if err != nil {
			errs.collect(fmt.Errorf("Failed to get public key, %w", err))
			continue
		}
		dup := false
		for _, k := range keys {
			if fingerprint(pub) == fingerprint(k.pub) {
				errs.collect(fmt.Errorf("[%s] Key with fingerprint %v is a duplicate. Not adding this one", f, fingerprint(k.pub)))
				dup = true
			}
		}
		if !dup {
			keys = append(keys, newKey{priv: priv, comment: comment, pub: pub, filename: f})
		}
	}

	if len(keys) == 0 {
		errs.collect(errors.New("No keys to add"))
		return nil, nil, errs
	}

	// Writing without the current keys would erase them from the device.
	l, err := loadKeys(node)
	if errors.Is(err, moolticute.ErrAmbiguous) && opts.mayInit() {
		l, err = nil, nil
	}
	if errors.Is(err, moolticute.ErrAmbiguous) {
		errs.collect(fmt.Errorf("Failed to load keys from Moolticute: %w\n"+
			"If the device holds no SSH keys yet, store the first one with: mc-agent add --init <key>", err))
		return nil, nil, errs
	}
	if err != nil {
		errs.collect(fmt.Errorf("Failed to load keys from Moolticute: %w\n", err))
		return nil, nil, errs
	}

	added, postQuantum := false, false
	for _, k := range keys {
		present := false
		for _, e := range l.usable() {
			p, err := store.PublicKey(e.Key.PrivateKey)
			if err == nil && fingerprint(p) == fingerprint(k.pub) {
				errs.collect(fmt.Errorf("[%s] This key with fingerprint %v is already in the keychain. Skipping.", k.filename, fingerprint(p)))
				present = true
			}
		}
		if present {
			continue
		}
		blob, err := store.MarshalKey(k.priv, k.comment)
		if err != nil {
			errs.collect(fmt.Errorf("[%s] Failed to parse, %w", k.filename, err))
			continue
		}
		e := store.ParseEntry(blob)
		l = append(l, e)
		added = true
		postQuantum = postQuantum || store.IsPostQuantum(e.Type)
	}

	if !added {
		errs.collect(errors.New("Nothing to add. Aborting."))
		return nil, nil, errs
	}

	if err := store.Save(context.Background(), node, l); err != nil {
		errs.collect(fmt.Errorf("Failed to send keys to device, %w", err))
		return nil, nil, errs
	}
	if postQuantum {
		// stderr: in cli mode stdout is the JSON read by the GUI.
		fmt.Fprintln(errOut, store.PostQuantumWarning)
	}
	return l, errs, nil
}

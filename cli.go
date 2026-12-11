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
	"unicode"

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

// keyList holds the device entries in device order. Keys are numbered by
// their position on the device, so an unusable entry keeps its number.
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

func loadKeys(node store.Node) (keyList, error) {
	entries, err := store.Load(context.Background(), node)
	if err != nil {
		return nil, err
	}
	for i, e := range entries {
		if e.Key == nil {
			slog.Debug("cannot read key from the device", "index", i, "type", e.Type, "error", e.Err)
		}
	}
	slog.Debug("keys loaded from the device", "count", len(entries))
	return entries, nil
}

// sanitize replaces the control characters a key comment may carry, so that
// printing it cannot drive the terminal.
func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r >= 0x7f && r <= 0x9f {
			return '?'
		}
		return r
	}, s)
}

const unsupportedSuffix = " - unsupported key, kept on the device"

// placeholder stands for an entry that cannot be shown. The GUI reads the
// first word of PublicKey as the type and the words after the second as the
// comment, and deletes by position: the entry must keep its slot.
// entryType is a single printable word: the GUI splits PublicKey on spaces.
func entryType(typ string) string {
	if typ == "" || strings.ContainsFunc(typ, unicode.IsSpace) {
		return "unknown"
	}
	return sanitize(typ)
}

func placeholder(typ string) jsonKey {
	return jsonKey{PublicKey: entryType(typ) + unsupportedSuffix}
}

func isPlaceholder(k jsonKey) bool { return k.PrivateKey == "" }

// toJSON returns one element per device entry. warn receives the entries
// replaced by a placeholder; it may be nil.
func toJSON(l keyList, warn io.Writer) []jsonKey {
	out := make([]jsonKey, 0, len(l))
	for i, e := range l {
		k, err := entryJSON(e)
		if err != nil {
			if warn != nil {
				fmt.Fprintf(warn, "Warning: key #%d (%s) cannot be used: %s\n", i, entryType(e.Type), sanitize(err.Error()))
			}
			k = placeholder(e.Type)
		}
		out = append(out, k)
	}
	return out
}

func entryJSON(e store.Entry) (jsonKey, error) {
	if e.Key == nil {
		if e.Err == nil {
			return jsonKey{}, errors.New("unreadable key")
		}
		return jsonKey{}, e.Err
	}
	pub, err := store.AgentKey(e.Key)
	if err != nil {
		return jsonKey{}, fmt.Errorf("public key: %w", err)
	}
	block, err := keyfile.PEM(e.Key.PrivateKey, e.Key.Comment)
	if err != nil {
		return jsonKey{}, fmt.Errorf("private key export: %w", err)
	}
	return jsonKey{
		PublicKey:   pub.String(),
		Fingerprint: store.Fingerprint(pub) + " " + pub.Comment + " (" + pub.Format + ")",
		PrivateKey:  string(pem.EncodeToMemory(block)),
	}, nil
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
	return toJSON(l, errOut), nil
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
	return marshalJSON(toJSON(l, nil)), nil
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

	// Comments come from the device: only the PEM output is left as is,
	// since its comment is encoded.
	field := func(k jsonKey) string {
		switch {
		case isPlaceholder(k):
			return k.PublicKey
		case action == listPubFinger:
			return sanitize(k.Fingerprint)
		case action == listPrivKey:
			return k.PrivateKey
		}
		return sanitize(k.PublicKey)
	}

	if keyNum >= 0 {
		if isPlaceholder(keys[keyNum]) {
			err := fmt.Errorf("key %d cannot be used: %s", keyNum, keys[keyNum].PublicKey)
			fmt.Fprintln(errOut, "Error:", err)
			return err
		}
		fmt.Fprintf(out, "%s\n", field(keys[keyNum]))
		return nil
	}
	for i, k := range keys {
		if action == listPrivKey {
			fmt.Fprintf(out, "Private key %d:\n%s\n", i, field(k))
		} else {
			fmt.Fprintf(out, "[%d]: %s\n", i, field(k))
		}
	}
	return nil
}

// delOpts guards the deletion of every key, which cannot be undone.
type delOpts struct {
	yes bool
	// confirm asks the user; nil means nobody can answer.
	confirm func(prompt string) bool
}

const deleteAllPrompt = "Delete every SSH key stored on the device? This cannot be undone. [y/N] "

var errAborted = errors.New("aborted, nothing deleted")

func delKeysCommand(out, errOut io.Writer, node store.Node, keyNum int, opts delOpts) error {
	if keyNum == -1 && !opts.yes {
		if opts.confirm == nil {
			err := fmt.Errorf("%w: deleting every key needs a confirmation: run it from a terminal, or pass --yes", errUsage)
			fmt.Fprintln(errOut, "Error:", err)
			return err
		}
		if !opts.confirm(deleteAllPrompt) {
			fmt.Fprintln(errOut, "Aborted, nothing deleted.")
			return errAborted
		}
	}
	if _, err := delKeys(node, keyNum); err != nil {
		fmt.Fprintln(errOut, "Failed to delete key:", err)
		return err
	}
	fmt.Fprintln(out, "Key deleted successfully")
	return nil
}

// delKeys removes the entry at position keyNum on the device, or every entry
// when keyNum is -1, and returns the entries left. Erasing every key needs no
// read: nothing on the device is meant to survive it.
func delKeys(node store.Node, keyNum int) (keyList, error) {
	ctx := context.Background()
	if keyNum < -1 {
		return nil, fmt.Errorf("%w: invalid key number %d, -1 deletes every key", errUsage, keyNum)
	}
	if keyNum == -1 {
		if err := store.Save(ctx, node, nil); err != nil {
			return nil, fmt.Errorf("Failed to remove all keys: %w", err)
		}
		return nil, nil
	}

	l, err := loadKeys(node)
	if err != nil {
		return nil, fmt.Errorf("Failed to load keys from Moolticute: %w\n", err)
	}
	if keyNum >= len(l) {
		return l, fmt.Errorf("Error: %d is out of range. Only %d keys available.", keyNum, len(l))
	}
	l = slices.Delete(slices.Clone(l), keyNum, keyNum+1)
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

func haveTerminal() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) //nolint:gosec // file descriptors fit in an int
}

func askTerminal(prompt string) bool {
	return askYesNo(os.Stdin, os.Stderr, prompt)
}

// confirmInit asks on the terminal. Without one there is nobody to answer,
// which counts as no.
func confirmInit(prompt string) bool {
	return haveTerminal() && askTerminal(prompt)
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

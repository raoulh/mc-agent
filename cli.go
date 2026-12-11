package main

import (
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

	"github.com/raoulh/mc-agent/internal/keyfile"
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

// listKeys never fails on an unreadable device: the GUI and the list
// commands show it as an empty device.
func listKeys(node store.Node) ([]jsonKey, error) {
	l, err := loadKeys(node)
	if err != nil {
		slog.Warn("cannot load keys from the device", "error", err)
	}
	return toJSON(l)
}

func marshalJSON(keys []jsonKey) string {
	j, _ := json.Marshal(keys) //nolint:gosec // G117: the GUI reads the private keys from this JSON
	return string(j)
}

func doCliAction(out io.Writer, node store.Node, action string, keyNum int, filenames []string) {
	slog.Debug("CLI action", "action", action)
	var jsonData string

	switch action {
	case "list":
		keys, err := listKeys(node)
		if err != nil {
			jsonData = jsonError(fmt.Sprintf("Failed to list: %v", err))
		} else {
			jsonData = marshalJSON(keys)
		}
	case "delete":
		l, err := delKeys(node, keyNum)
		jsonData = keysOrError(l, err, "Failed to delete key: %v")
	case "add":
		l, err := addKeys(node, filenames)
		jsonData = keysOrError(l, err, "Failed to add key:\n%v")
	}

	fmt.Fprintln(out, jsonData)
}

func keysOrError(l keyList, err error, format string) string {
	if err != nil {
		return jsonError(fmt.Sprintf(format, err))
	}
	keys, err := toJSON(l)
	if err != nil {
		return jsonError(fmt.Sprintf("Failed to parse key: %v", err))
	}
	return marshalJSON(keys)
}

type listAction int

const (
	listPublicKeys listAction = iota
	listPubFinger
	listPrivKey
)

func listKeysCommand(out io.Writer, node store.Node, action listAction, keyNum int) {
	keys, err := listKeys(node)
	if err != nil {
		fmt.Fprintln(out, "Error:", err)
		return
	}

	if keyNum >= len(keys) {
		fmt.Fprintln(out, "Error:", keyNum, "is out of range. Only", len(keys), "keys available.")
		return
	}

	if len(keys) == 0 {
		fmt.Fprintln(out, "No keys.")
		return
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
		return
	}
	for i, k := range keys {
		if action == listPrivKey {
			fmt.Fprintf(out, "Private key %d:\n%s\n", i, k.PrivateKey)
		} else {
			fmt.Fprintf(out, "[%d]: %s\n", i, field(k))
		}
	}
}

func delKeysCommand(out io.Writer, node store.Node, keyNum int) {
	if _, err := delKeys(node, keyNum); err != nil {
		fmt.Fprintln(out, "Failed to delete key:", err)
	} else {
		fmt.Fprintln(out, "Key deleted successfully")
	}
}

// delKeys removes the keyNum-th key, or every key when keyNum is negative,
// and returns the keys left on the device.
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

func addKeysCommand(out io.Writer, node store.Node, filenames []string) {
	if _, err := addKeys(node, filenames); err != nil {
		fmt.Fprintf(out, "Errors collected:\n%s", err)
	} else {
		fmt.Fprintln(out, "Key added successfully")
	}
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

// addKeys stores the keys of the given files on the device. Any skipped
// file is reported as an error, even when other keys were stored.
func addKeys(node store.Node, filenames []string) (keyList, error) {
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
		return nil, errs
	}

	// Writing without the current keys would erase them from the device.
	l, err := loadKeys(node)
	if err != nil {
		errs.collect(fmt.Errorf("Failed to load keys from Moolticute: %w\n", err))
		return nil, errs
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
		return nil, errs
	}

	if err := store.Save(context.Background(), node, l); err != nil {
		errs.collect(fmt.Errorf("Failed to send keys to device, %w", err))
	} else if postQuantum {
		// stderr: in cli mode stdout is the JSON read by the GUI.
		fmt.Fprintln(os.Stderr, store.PostQuantumWarning)
	}
	if len(errs) > 0 {
		return l, errs
	}
	return l, nil
}

package main

// Generates the compatibility fixtures in internal/store/testdata/legacy
// by running the ORIGINAL write and display paths of mc-agent (commit 30e78a7).
//
//	MC_GEN_LEGACY_FIXTURES=1 go test -count=1 -run '^TestGenerateLegacyFixtures$' .
//
// Must never be run against modernised code: the fixtures are the reference.

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/ioutil"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

const legacyDir = "internal/store/testdata/legacy"

type legacyKey struct {
	Name    string
	Type    string
	Comment string
}

// Fixed order: it is the order of the entries in node_data/all.b64.
var legacyKeys = []legacyKey{
	{"rsa-2048", "ssh-rsa", "alice@example.com"},
	{"rsa-4096", "ssh-rsa", "legacy key with spaces"},
	{"ecdsa-256", "ecdsa-sha2-nistp256", "légacy clé ✓"},
	{"ecdsa-384", "ecdsa-sha2-nistp384", "work-laptop"},
	{"ecdsa-521", "ecdsa-sha2-nistp521", ""},
	{"ed25519", "ssh-ed25519", "ed25519 test key 2026"},
	{"dsa-1024", "ssh-dss", "dsa legacy key"},
}

// fakeMoolticute is a minimal Moolticute websocket daemon: it answers
// get_data_node with getNodeData and records the node_data of set_data_node.
type fakeMoolticute struct {
	srv *httptest.Server

	mu          sync.Mutex
	getNodeData string
	setNodeData []string
	setService  []string
}

func newFakeMoolticute(t *testing.T) *fakeMoolticute {
	t.Helper()
	f := &fakeMoolticute{}
	up := websocket.Upgrader{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			_, data, err := c.ReadMessage()
			if err != nil {
				return
			}
			var m MoolticuteMsgRaw
			if err := json.Unmarshal(data, &m); err != nil {
				return
			}
			var d MsgData
			if m.Data != nil {
				if err := json.Unmarshal(*m.Data, &d); err != nil {
					return
				}
			}

			f.mu.Lock()
			reply := MoolticuteMsg{Msg: m.Msg, ClientId: m.ClientId, Data: MsgData{Service: d.Service}}
			switch m.Msg {
			case "get_data_node":
				reply.Data.NodeData = f.getNodeData
			case "set_data_node":
				f.setNodeData = append(f.setNodeData, d.NodeData)
				f.setService = append(f.setService, d.Service)
			}
			f.mu.Unlock()

			out, _ := json.Marshal(reply)
			if err := c.WriteMessage(websocket.TextMessage, out); err != nil {
				return
			}
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeMoolticute) url() string {
	return "ws" + strings.TrimPrefix(f.srv.URL, "http")
}

func (f *fakeMoolticute) serve(nodeData string) {
	f.mu.Lock()
	f.getNodeData = nodeData
	f.mu.Unlock()
}

// lastSet returns the node_data of the last set_data_node and forgets all of them.
func (f *fakeMoolticute) lastSet(t *testing.T) string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.setNodeData) != 1 {
		t.Fatalf("expected 1 set_data_node, got %d", len(f.setNodeData))
	}
	if f.setService[0] != "Moolticute SSH Keys" {
		t.Fatalf("unexpected service %q", f.setService[0])
	}
	nd := f.setNodeData[0]
	f.setNodeData, f.setService = nil, nil
	return nd
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() {
		b, _ := ioutil.ReadAll(r)
		done <- string(b)
	}()
	func() {
		defer func() {
			os.Stdout = old
			w.Close()
		}()
		fn()
	}()
	out := <-done
	r.Close()
	return out
}

func writeLegacyFile(t *testing.T, rel string, data []byte) {
	t.Helper()
	p := filepath.Join(legacyDir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ioutil.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func legacyMcKeys(t *testing.T, keys []legacyKey) []McKey {
	t.Helper()
	var out []McKey
	for _, k := range keys {
		raw, err := ioutil.ReadFile(filepath.Join(legacyDir, "keys", k.Name))
		if err != nil {
			t.Fatal(err)
		}
		priv, err := ssh.ParseRawPrivateKey(raw)
		if err != nil {
			t.Fatalf("%s: %v", k.Name, err)
		}
		out = append(out, McKey{PrivateKey: priv, Comment: k.Comment})
	}
	return out
}

func TestGenerateLegacyFixtures(t *testing.T) {
	if os.Getenv("MC_GEN_LEGACY_FIXTURES") != "1" {
		t.Skip("set MC_GEN_LEGACY_FIXTURES=1 to regenerate the legacy fixtures")
	}

	fake := newFakeMoolticute(t)

	// Globals normally filled by main().
	url := fake.url()
	debug, progress := false, false
	oldURL, oldDebug, oldProgress := mcUrl, debugOpt, outputProgress
	mcUrl, debugOpt, outputProgress = &url, &debug, &progress
	oldLogOut, oldLogFlags := log.Writer(), log.Flags()
	log.SetOutput(ioutil.Discard)
	t.Cleanup(func() {
		mcUrl, debugOpt, outputProgress = oldURL, oldDebug, oldProgress
		log.SetOutput(oldLogOut)
		log.SetFlags(oldLogFlags)
	})

	// Write path: ToBlob -> McSetKeys -> node_data captured by the fake server.
	send := func(keys []McKey) (blobs [][]byte, nodeData string) {
		t.Helper()
		var bin McBinKeys
		for _, k := range keys {
			bin = append(bin, k.ToBlob())
		}
		if err := McSetKeys(&bin); err != nil {
			t.Fatalf("McSetKeys: %v", err)
		}
		return bin, fake.lastSet(t)
	}

	all := legacyMcKeys(t, legacyKeys)
	for i, k := range legacyKeys {
		blobs, nd := send(all[i : i+1])
		if len(blobs[0]) == 0 {
			t.Fatalf("%s: empty blob", k.Name)
		}
		writeLegacyFile(t, "blobs/"+k.Name+".bin", blobs[0])
		writeLegacyFile(t, "node_data/"+k.Name+".b64", []byte(nd))
	}
	_, allND := send(all)
	writeLegacyFile(t, "node_data/all.b64", []byte(allND))

	// Empty list, as sent after `delete --all`: ToMcKeys of an agent with no keys.
	var emptyAgent SshAgent
	if err := McSetKeys(emptyAgent.ToMcKeys()); err != nil {
		t.Fatalf("McSetKeys(empty): %v", err)
	}
	emptyND := fake.lastSet(t)
	writeLegacyFile(t, "node_data/empty.b64", []byte(emptyND))

	// Read and display path.
	fake.serve(allND)
	cli := captureStdout(t, func() { doCliAction("list", 0, nil) })
	writeLegacyFile(t, "golden/cli_list_all.json", []byte(cli))
	writeLegacyFile(t, "golden/public_all.txt", []byte(captureStdout(t, func() { listKeysCommand(ListPublicKeys, -1) })))
	writeLegacyFile(t, "golden/public_l_all.txt", []byte(captureStdout(t, func() { listKeysCommand(ListPubFinger, -1) })))
	writeLegacyFile(t, "golden/private_all.txt", []byte(captureStdout(t, func() { listKeysCommand(ListPrivKey, -1) })))

	fake.serve(emptyND)
	writeLegacyFile(t, "golden/cli_list_empty.json", []byte(captureStdout(t, func() { doCliAction("list", 0, nil) })))

	// Sanity: all.b64 reloads through the original code with the right count.
	fake.serve(allND)
	loaded, err := McLoadKeys()
	if err != nil {
		t.Fatalf("McLoadKeys: %v", err)
	}
	if len(*loaded) != len(legacyKeys) {
		t.Fatalf("McLoadKeys: %d keys, want %d", len(*loaded), len(legacyKeys))
	}
	ag := NewSshAgent()
	if err := ag.addKeysToKeychain(loaded); err != nil {
		t.Fatalf("addKeysToKeychain: %v", err)
	}
	if len(ag.Keys) != len(legacyKeys) {
		t.Fatalf("agent holds %d keys, want %d", len(ag.Keys), len(legacyKeys))
	}
	for i, k := range legacyKeys {
		if ag.Keys[i].Comment != k.Comment {
			t.Errorf("%s: reloaded comment %q, want %q", k.Name, ag.Keys[i].Comment, k.Comment)
		}
	}
	var jl []JsonKey
	if err := json.Unmarshal([]byte(cli), &jl); err != nil || len(jl) != len(legacyKeys) {
		t.Fatalf("cli_list_all.json: %d entries, err %v", len(jl), err)
	}

	writeLegacyManifest(t)
}

func writeLegacyManifest(t *testing.T) {
	t.Helper()

	var b bytes.Buffer
	b.WriteString("# Legacy fixtures\n\n")
	b.WriteString("TEST KEYS, NEVER REUSE. The private keys in `keys/` are published test material.\n\n")
	b.WriteString("Reference data produced by the ORIGINAL mc-agent code (commit 30e78a7) before any\n")
	b.WriteString("modernisation. They must never be regenerated with the new code: they define the\n")
	b.WriteString("byte-for-byte format already stored in users' Mooltipass devices.\n\n")
	b.WriteString("## Provenance\n\n")
	fmt.Fprintf(&b, "- source commit: 30e78a7 (go.mod untouched: x/crypto v0.0.0-20201221181555-eec23a3978ad)\n")
	fmt.Fprintf(&b, "- generated with: %s\n", runtime.Version())
	b.WriteString("- regeneration (original code only, from the repository root):\n\n")
	b.WriteString("  `MC_GEN_LEGACY_FIXTURES=1 go test -count=1 -run '^TestGenerateLegacyFixtures$' .`\n\n")
	b.WriteString("- keys/: rsa, ecdsa, ed25519 by `ssh-keygen -t <type> [-b <bits>] -N \"\" -C <comment>` (OpenSSH 10.6,\n")
	b.WriteString("  default OpenSSH private key format); dsa-1024 generated in Go (`crypto/dsa`, L1024N160),\n")
	b.WriteString("  PEM \"DSA PRIVATE KEY\" in the layout of `pemBlockForKey` (OpenSSH 10.6 cannot generate DSA).\n")
	b.WriteString("  No passphrase. Keys are inputs, not regenerated.\n\n")
	b.WriteString("## What each directory holds\n\n")
	b.WriteString("- `blobs/<name>.bin`: output of `McKey{PrivateKey, Comment}.ToBlob()` (agent ADD_IDENTITY message).\n")
	b.WriteString("- `node_data/<name>.b64`: `node_data` sent by `McSetKeys` for that single key.\n")
	b.WriteString("- `node_data/all.b64`: same for all keys, in the order below.\n")
	b.WriteString("- `node_data/empty.b64`: `node_data` sent by `McSetKeys(SshAgent{}.ToMcKeys())`\n")
	b.WriteString("  (what `delete --all` sends). It is NOT empty: gob of a nil `McBinKeys` is a non-empty\n")
	b.WriteString("  payload, so Moolticute's \"node_data is empty\" check does not trigger.\n")
	b.WriteString("- `golden/cli_list_all.json`: stdout of `doCliAction(\"list\", 0, nil)` served all.b64.\n")
	b.WriteString("- `golden/cli_list_empty.json`: same, served empty.b64.\n")
	b.WriteString("- `golden/public_all.txt`, `public_l_all.txt`, `private_all.txt`: stdout of\n")
	b.WriteString("  `listKeysCommand(ListPublicKeys | ListPubFinger | ListPrivKey, -1)` served all.b64.\n\n")
	b.WriteString("## Keys, in node_data/all.b64 order\n\n")
	b.WriteString("| # | name | type | comment |\n|---|------|------|---------|\n")
	for i, k := range legacyKeys {
		fmt.Fprintf(&b, "| %d | %s | %s | `%s` |\n", i, k.Name, k.Type, k.Comment)
	}
	b.WriteString("\n## sha256\n\n")

	var files []string
	err := filepath.Walk(legacyDir, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !fi.IsDir() && fi.Name() != "MANIFEST.md" {
			rel, _ := filepath.Rel(legacyDir, p)
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(files)
	b.WriteString("```\n")
	for _, f := range files {
		data, err := ioutil.ReadFile(filepath.Join(legacyDir, f))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%x  %s\n", sha256.Sum256(data), f)
	}
	b.WriteString("```\n")

	writeLegacyFile(t, "MANIFEST.md", b.Bytes())
}

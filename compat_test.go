//go:build compat

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/raoulh/mc-agent/internal/moolticute/mctest"
	"github.com/raoulh/mc-agent/internal/store"
)

var compatKeys = []string{"ed25519", "ecdsa-256", "ecdsa-384", "ecdsa-521", "rsa-2048", "rsa-4096"}

// legacyBinary is the pre-rewrite mc-agent (commit 30e78a7), built by
// `make compat` or by the CI job.
func legacyBinary(t *testing.T) string {
	t.Helper()
	path := os.Getenv("MC_AGENT_LEGACY")
	if path == "" {
		t.Skip("MC_AGENT_LEGACY is not set")
	}
	if _, err := os.Stat(path); err != nil {
		t.Skipf("legacy binary: %v", err)
	}
	return path
}

// runBin runs bin against srv: -m is always given, the default URL being a
// real Moolticute.
func runBin(t *testing.T, bin string, srv *mctest.Server, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	var o, e bytes.Buffer
	cmd := exec.Command(bin, append([]string{"-m", srv.URL()}, args...)...)
	cmd.Stdout, cmd.Stderr = &o, &e
	err := cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return o.String(), e.String(), code
}

func keyPaths(names ...string) []string {
	var paths []string
	for _, n := range names {
		paths = append(paths, filepath.Join(legacyDir, "keys", n))
	}
	return paths
}

func nodeBlobs(t *testing.T, srv *mctest.Server) [][]byte {
	t.Helper()
	node, ok := srv.Node(store.Service)
	if !ok {
		t.Fatal("no node on the device")
	}
	blobs, err := store.DecodeNode(node)
	if err != nil {
		t.Fatal(err)
	}
	return blobs
}

func listJSON(t *testing.T, bin string, srv *mctest.Server) string {
	t.Helper()
	out, errOut, code := runBin(t, bin, srv, "cli", "-c", "list")
	if code != 0 {
		t.Fatalf("%s cli -c list: exit %d, stderr %q", filepath.Base(bin), code, errOut)
	}
	return out
}

func TestCompatNewWritesLegacyReads(t *testing.T) {
	legacy := legacyBinary(t)
	srv := device(t, "empty")
	if out, errOut, code := runBin(t, binPath, srv, append([]string{"add"}, keyPaths(compatKeys...)...)...); code != 0 {
		t.Fatalf("add: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if n := len(nodeBlobs(t, srv)); n != len(compatKeys) {
		t.Fatalf("%d keys stored, want %d", n, len(compatKeys))
	}
	got, want := listJSON(t, legacy, srv), listJSON(t, binPath, srv)
	if got != want {
		t.Errorf("legacy list differs from the new one:\nlegacy: %.400s\nnew:    %.400s", got, want)
	}
}

func TestCompatLegacyWritesNewReads(t *testing.T) {
	legacy := legacyBinary(t)
	srv := device(t, "empty")
	first := compatKeys[:4]
	if out, errOut, code := runBin(t, legacy, srv, append([]string{"add"}, keyPaths(first...)...)...); code != 0 {
		t.Fatalf("legacy add: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	before := nodeBlobs(t, srv)
	if len(before) != len(first) {
		t.Fatalf("%d keys stored by the legacy binary, want %d", len(before), len(first))
	}
	got, want := listJSON(t, binPath, srv), listJSON(t, legacy, srv)
	if got != want {
		t.Errorf("new list differs from the legacy one:\nnew:    %.400s\nlegacy: %.400s", got, want)
	}

	// The rewrite appends: the blobs the legacy binary wrote are kept as is.
	if out, errOut, code := runBin(t, binPath, srv, append([]string{"add"}, keyPaths(compatKeys[4:]...)...)...); code != 0 {
		t.Fatalf("add: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	after := nodeBlobs(t, srv)
	if len(after) != len(compatKeys) {
		t.Fatalf("%d keys stored, want %d", len(after), len(compatKeys))
	}
	for i, b := range before {
		if !slices.Equal(after[i], b) {
			t.Errorf("blob %d rewritten by the new binary", i)
		}
	}
	if got, want := listJSON(t, legacy, srv), listJSON(t, binPath, srv); got != want {
		t.Errorf("legacy list differs after the rewrite:\nlegacy: %.400s\nnew:    %.400s", got, want)
	}
}

// A post-quantum key is not in the legacy format: the legacy binary cannot
// read the node, which the documentation announces. The node must be left
// untouched by the read.
func TestCompatLegacyOnPostQuantumNode(t *testing.T) {
	legacy := legacyBinary(t)
	srv := device(t, "empty")
	if _, errOut, code := runBin(t, binPath, srv, "add", pqKey); code != 0 {
		t.Fatalf("add: exit %d, stderr %q", code, errOut)
	}
	node, _ := srv.Node(store.Service)
	writes := len(srv.Received())

	out, errOut, code := runBin(t, legacy, srv, "cli", "-c", "list")
	t.Logf("legacy cli -c list on a post-quantum node: exit %d, stdout %q, stderr %q", code, out, errOut)
	var res struct {
		Error bool `json:"error"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || !res.Error {
		t.Errorf("the legacy binary did not report a read failure: %q", out)
	}
	if got, _ := srv.Node(store.Service); got != node || len(srv.Received()) != writes {
		t.Errorf("the legacy read changed the node")
	}
}

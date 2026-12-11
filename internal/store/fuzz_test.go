package store

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

// seedFiles adds every file matching the glob (relative to the package) to the corpus.
func seedFiles(f *testing.F, pattern string, add func([]byte)) {
	f.Helper()
	files, err := filepath.Glob(pattern)
	if err != nil || len(files) == 0 {
		f.Fatalf("no seed files for %q (err %v)", pattern, err)
	}
	for _, p := range files {
		b, err := os.ReadFile(p) //nolint:gosec // test fixtures
		if err != nil {
			f.Fatal(err)
		}
		add(b)
	}
}

// ParseEntry must keep the blob it was given and never panic, whatever the
// bytes: a corrupt entry may not make a device unreadable.
func FuzzParseBlob(f *testing.F) {
	for _, pattern := range []string{"testdata/legacy/blobs/*.bin", "testdata/certs/*.bin"} {
		seedFiles(f, pattern, func(b []byte) {
			f.Add(b)
			f.Add(b[:len(b)/2])
		})
	}
	f.Add([]byte(nil))
	f.Add([]byte{17})
	f.Fuzz(func(t *testing.T, blob []byte) {
		e := ParseEntry(blob)
		if !bytes.Equal(e.Raw, blob) {
			t.Fatal("Raw differs from the input blob")
		}
		if (e.Key == nil) == (e.Err == nil) {
			t.Fatalf("key %v and error %v are not exclusive", e.Key != nil, e.Err)
		}
		if e.Key == nil {
			return
		}
		if _, err := AgentKey(e.Key); err != nil {
			t.Fatalf("a parsed key has no public key: %v", err)
		}
	})
}

// DecodeNode and EncodeNode must agree on whatever the device hands out.
func FuzzDecodeNode(f *testing.F) {
	seedFiles(f, "testdata/legacy/node_data/*.b64", func(b []byte) { f.Add(string(bytes.TrimSpace(b))) })
	f.Add("")
	f.Add("!!")
	f.Add(base64.StdEncoding.EncodeToString([]byte("not a gob")))
	f.Fuzz(func(t *testing.T, nodeData string) {
		blobs, err := DecodeNode(nodeData)
		if err != nil {
			return
		}
		enc, err := EncodeNode(blobs)
		if err != nil {
			return // too large to fit the device
		}
		again, err := DecodeNode(enc)
		if err != nil {
			t.Fatalf("own encoding not decodable: %v", err)
		}
		if len(again) != len(blobs) {
			t.Fatalf("%d blobs became %d", len(blobs), len(again))
		}
		for i := range blobs {
			if !bytes.Equal(blobs[i], again[i]) {
				t.Fatalf("blob %d changed", i)
			}
		}
		for _, b := range blobs {
			_ = ParseEntry(b)
		}
	})
}

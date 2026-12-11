package pageant

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func frame(msg []byte) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(len(msg))) //nolint:gosec // test messages are small
	return append(b, msg...)
}

func TestServeOneList(t *testing.T) {
	kr := agent.NewKeyring()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := kr.Add(agent.AddedKey{PrivateKey: priv, Comment: "k"}); err != nil {
		t.Fatal(err)
	}
	const requestIdentities = 11
	reply, err := serveOne(kr, frame([]byte{requestIdentities}))
	if err != nil {
		t.Fatal(err)
	}
	if n := binary.BigEndian.Uint32(reply); int(n) != len(reply)-4 {
		t.Fatalf("reply length %d, frame %d", n, len(reply))
	}
	const identitiesAnswer = 12
	if reply[4] != identitiesAnswer || binary.BigEndian.Uint32(reply[5:]) != 1 {
		t.Fatalf("unexpected reply % x", reply[:9])
	}
	signer, _ := ssh.NewSignerFromKey(priv)
	if !bytes.Contains(reply, signer.PublicKey().Marshal()) {
		t.Fatal("key missing from reply")
	}
}

func TestServeOneTruncated(t *testing.T) {
	if _, err := serveOne(agent.NewKeyring(), []byte{0, 0, 0, 9, 11}); err == nil {
		t.Fatal("truncated request answered")
	}
	if _, err := serveOne(agent.NewKeyring(), nil); err == nil {
		t.Fatal("empty request answered")
	}
}

package pageant

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type keyring struct{ agent.Agent }

func (k keyring) Serve(rw io.ReadWriter) error { return agent.ServeAgent(k.Agent, rw) }

// bigReply answers every request with a reply of n bytes of payload.
type bigReply int

func (n bigReply) Serve(rw io.ReadWriter) error {
	var head [4]byte
	if _, err := io.ReadFull(rw, head[:]); err != nil {
		return err
	}
	if _, err := io.CopyN(io.Discard, rw, int64(binary.BigEndian.Uint32(head[:]))); err != nil {
		return err
	}
	reply := frame(bytes.Repeat([]byte{12}, int(n)))
	if _, err := rw.Write(reply); err != nil {
		return err
	}
	return io.EOF
}

type failing struct{}

func (failing) Serve(io.ReadWriter) error { return errors.New("boom") }

const (
	requestIdentities = 11
	identitiesAnswer  = 12
)

func frame(msg []byte) []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(len(msg))) //nolint:gosec // test messages are small
	return append(b, msg...)
}

func newKeyring(t *testing.T) (keyring, ssh.PublicKey) {
	t.Helper()
	kr := agent.NewKeyring()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := kr.Add(agent.AddedKey{PrivateKey: priv, Comment: "k"}); err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return keyring{kr}, signer.PublicKey()
}

func TestServeOneList(t *testing.T) {
	kr, pub := newKeyring(t)
	reply, err := serveOne(kr, frame([]byte{requestIdentities}))
	if err != nil {
		t.Fatal(err)
	}
	if n := binary.BigEndian.Uint32(reply); int(n) != len(reply)-4 {
		t.Fatalf("reply length %d, frame %d", n, len(reply))
	}
	if reply[4] != identitiesAnswer || binary.BigEndian.Uint32(reply[5:]) != 1 {
		t.Fatalf("unexpected reply % x", reply[:9])
	}
	if !bytes.Contains(reply, pub.Marshal()) {
		t.Fatal("key missing from reply")
	}
}

func TestServeOneTruncated(t *testing.T) {
	kr := keyring{agent.NewKeyring()}
	if _, err := serveOne(kr, []byte{0, 0, 0, 9, 11}); err == nil {
		t.Fatal("truncated request answered")
	}
	if _, err := serveOne(kr, nil); err == nil {
		t.Fatal("empty request answered")
	}
}

func TestMappingName(t *testing.T) {
	long := append(bytes.Repeat([]byte{'a'}, maxMapNameLen-1), 0)
	for _, tc := range []struct {
		name string
		in   []byte
		want string
		ok   bool
	}{
		{"putty", []byte("PageantRequest0001abcd\x00"), "PageantRequest0001abcd", true},
		{"trailing bytes", []byte("abc\x00garbage"), "abc", true},
		{"max length", long, string(long[:maxMapNameLen-1]), true},
		{"too long", append([]byte{'a'}, long...), "", false},
		{"no NUL", []byte("abc"), "", false},
		{"empty", []byte{0}, "", false},
		{"nothing", nil, "", false},
		{"control byte", []byte("a\nb\x00"), "", false},
		{"high byte", []byte("a\xffb\x00"), "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := mappingName(tc.in)
			if (err == nil) != tc.ok || got != tc.want {
				t.Fatalf("mappingName(%q) = %q, %v", tc.in, got, err)
			}
		})
	}
}

func view(size int, req []byte) []byte {
	v := make([]byte, size)
	copy(v, req)
	return v
}

func TestHandleViewList(t *testing.T) {
	kr, pub := newKeyring(t)
	v := view(8192, frame([]byte{requestIdentities}))
	ok, err := handleView(kr, v, nil)
	if !ok || err != nil {
		t.Fatalf("handleView = %v, %v", ok, err)
	}
	n := binary.BigEndian.Uint32(v)
	if v[4] != identitiesAnswer || !bytes.Contains(v[:4+n], pub.Marshal()) {
		t.Fatalf("unexpected reply % x", v[:9])
	}
}

func TestHandleViewBadRequest(t *testing.T) {
	kr, _ := newKeyring(t)
	for _, tc := range []struct {
		name    string
		view    []byte
		written bool
	}{
		{"tiny view", []byte{0, 0, 0}, false},
		{"no room for failure", []byte{0, 0, 0, 0}, false},
		{"zero length", view(64, []byte{0, 0, 0, 0}), true},
		{"length past view", view(64, []byte{0, 0, 0, 61, 11}), true},
		{"huge length", view(64, []byte{0xff, 0xff, 0xff, 0xff, 11}), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := append([]byte(nil), tc.view...)
			ok, err := handleView(kr, v, nil)
			if err == nil {
				t.Fatal("bad request accepted")
			}
			if ok != tc.written {
				t.Fatalf("written = %v, want %v", ok, tc.written)
			}
			if ok && !bytes.Equal(v[:5], failureReply) {
				t.Fatalf("view starts with % x, want SSH_AGENT_FAILURE", v[:5])
			}
			if len(v) > 5 && !bytes.Equal(v[5:], tc.view[5:]) {
				t.Fatal("bytes past the failure reply were changed")
			}
		})
	}
}

func TestHandleViewExactFit(t *testing.T) {
	v := view(64, frame([]byte{requestIdentities}))
	ok, err := handleView(bigReply(60), v, nil)
	if !ok || err != nil {
		t.Fatalf("handleView = %v, %v", ok, err)
	}
	if binary.BigEndian.Uint32(v) != 60 || v[63] != 12 {
		t.Fatalf("reply not written in full: % x", v[:8])
	}
}

func TestHandleViewReplyTooBig(t *testing.T) {
	v := view(8192, frame([]byte{requestIdentities}))
	guard := append([]byte(nil), v[5:]...)
	var warn bytes.Buffer
	ok, err := handleView(bigReply(8192-3), v, &warn)
	if !errors.Is(err, ErrReplyTooBig) || !ok {
		t.Fatalf("handleView = %v, %v", ok, err)
	}
	if !bytes.Equal(v[:5], failureReply) || !bytes.Equal(v[5:], guard) {
		t.Fatal("expected SSH_AGENT_FAILURE and nothing else")
	}
	if !strings.Contains(warn.String(), `\\.\pipe\openssh-ssh-agent`) {
		t.Fatalf("warning does not point to the named pipe: %q", warn.String())
	}
}

func TestHandleViewHandlerError(t *testing.T) {
	v := view(64, frame([]byte{requestIdentities}))
	ok, err := handleView(failing{}, v, nil)
	if err == nil || !ok || !bytes.Equal(v[:5], failureReply) {
		t.Fatalf("handleView = %v, %v, view % x", ok, err, v[:5])
	}
}

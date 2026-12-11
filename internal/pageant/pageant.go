// Package pageant serves SSH agent requests the way PuTTY's Pageant does: a
// hidden window receives WM_COPYDATA messages naming a shared memory mapping
// that holds the request and receives the reply.
package pageant

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// ErrAlreadyRunning is returned when another Pageant window exists.
var ErrAlreadyRunning = errors.New("a Pageant is already running")

// ErrReplyTooBig is returned when a reply does not fit in the client's
// shared memory; the client then gets SSH_AGENT_FAILURE.
var ErrReplyTooBig = errors.New("agent reply does not fit in the Pageant shared memory")

// Handler serves agent requests read from rw until it returns io.EOF, like
// mcagent.Agent.Serve.
type Handler interface {
	Serve(rw io.ReadWriter) error
}

// maxMapNameLen bounds the mapping name sent by clients, NUL included.
// PuTTY sends "PageantRequest%08x".
const maxMapNameLen = 260

var failureReply = []byte{0, 0, 0, 1, 5}

// mappingName extracts the NUL-terminated ANSI name sent in a COPYDATASTRUCT.
func mappingName(b []byte) (string, error) {
	if len(b) > maxMapNameLen {
		return "", fmt.Errorf("mapping name of %d bytes is too long", len(b))
	}
	end := bytes.IndexByte(b, 0)
	if end < 0 {
		return "", errors.New("mapping name is not NUL-terminated")
	}
	if end == 0 {
		return "", errors.New("empty mapping name")
	}
	for _, c := range b[:end] {
		if c < 0x20 || c > 0x7e {
			return "", fmt.Errorf("mapping name has a non-printable byte 0x%02x", c)
		}
	}
	return string(b[:end]), nil
}

// handleView answers the request held in view, the client's shared memory,
// and writes the reply in place. It reports whether a reply was written.
// Another process can change view at any time: everything is validated on
// private copies.
func handleView(h Handler, view []byte, warn io.Writer) (bool, error) {
	if len(view) < 4 {
		return false, fmt.Errorf("shared memory of %d bytes is too small", len(view))
	}
	var head [4]byte
	copy(head[:], view)
	n := binary.BigEndian.Uint32(head[:])
	if n == 0 || int64(n) > int64(len(view)-4) {
		return writeFailure(view), fmt.Errorf("request length %d does not fit in %d bytes", n, len(view))
	}
	req := make([]byte, 4+int(n))
	copy(req, head[:])
	copy(req[4:], view[4:])

	reply, err := serveOne(h, req)
	if err != nil {
		return writeFailure(view), err
	}
	if len(reply) > len(view) {
		msg := fmt.Sprintf("mc-agent: the reply (%d bytes) does not fit in the %d bytes shared by the Pageant client; "+
			`use the OpenSSH named pipe (\\.\pipe\openssh-ssh-agent) instead: post-quantum keys quickly exceed 8 KiB`,
			len(reply), len(view))
		if warn != nil {
			_, _ = fmt.Fprintln(warn, msg)
		}
		return writeFailure(view), ErrReplyTooBig
	}
	copy(view, reply)
	return true, nil
}

func writeFailure(view []byte) bool {
	if len(view) < len(failureReply) {
		return false
	}
	copy(view, failureReply)
	return true
}

type readWriter struct {
	io.Reader
	io.Writer
}

// serveOne answers the single length-prefixed agent request in req.
func serveOne(h Handler, req []byte) ([]byte, error) {
	var out bytes.Buffer
	err := h.Serve(readWriter{bytes.NewReader(req), &out})
	if errors.Is(err, io.EOF) && out.Len() > 0 {
		return out.Bytes(), nil
	}
	if err == nil || errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return nil, err
}

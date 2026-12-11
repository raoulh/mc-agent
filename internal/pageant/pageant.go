// Package pageant serves SSH agent requests the way PuTTY's Pageant does: a
// hidden window receives WM_COPYDATA messages naming a shared memory mapping
// that holds the request and receives the reply.
package pageant

import (
	"bytes"
	"errors"
	"io"

	"golang.org/x/crypto/ssh/agent"
)

// ErrAlreadyRunning is returned when another Pageant window exists.
var ErrAlreadyRunning = errors.New("a Pageant is already running")

// copyDataID tags the WM_COPYDATA messages sent by PuTTY's agent client.
const copyDataID = 0x804e50ba

type readWriter struct {
	io.Reader
	io.Writer
}

// serveOne answers the single length-prefixed agent request in req.
func serveOne(a agent.Agent, req []byte) ([]byte, error) {
	var out bytes.Buffer
	err := agent.ServeAgent(a, readWriter{bytes.NewReader(req), &out})
	if errors.Is(err, io.EOF) && out.Len() > 0 {
		return out.Bytes(), nil
	}
	if err == nil || errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return nil, err
}

// Package moolticute talks to the Moolticute daemon websocket to read and
// write a data node of the Mooltipass.
package moolticute

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
)

// DefaultURL is the websocket of a local Moolticute daemon.
const DefaultURL = "ws://localhost:30035"

const (
	msgGet    = "get_data_node"
	msgSet    = "set_data_node"
	msgExists = "data_node_exists"
	msgCache  = "list_files_cache"
	msgFiles  = "files_cache_list"

	statusUnlocked = "Unlocked"
	hwBLE          = "ble"
)

// Delays used when the matching Client field is zero.
const (
	DefaultHandshakeTimeout = 10 * time.Second
	DefaultProbeTimeout     = 10 * time.Second
	DefaultCacheInterval    = time.Second
)

// Moolticute broadcasts unrequested messages to every client: hitting this would break the session.
const readLimit = 4 << 20

// memoryModeWait bounds the wait for memorymgmt_changed once the status is
// known: some Moolticute versions never send it, and a device really in
// memory management mode also reports the MMMMode status.
const memoryModeWait = 300 * time.Millisecond

type msgData struct {
	Service         string `json:"service,omitempty"`
	FallbackService string `json:"fallback_service,omitempty"`
	NodeData        string `json:"node_data,omitempty"`
	Failed          bool   `json:"failed,omitempty"`
	ErrorMessage    string `json:"error_message,omitempty"`
	Exists          *bool  `json:"exists,omitempty"`
}

type request struct {
	Msg      string  `json:"msg"`
	Data     msgData `json:"data"`
	ClientID string  `json:"client_id,omitempty"`
}

type response struct {
	Msg      string          `json:"msg"`
	Data     json.RawMessage `json:"data"`
	ClientID string          `json:"client_id,omitempty"`
	Sync     *bool           `json:"sync,omitempty"`
}

var (
	// ErrBadAnswer is returned when Moolticute answers another client's request.
	ErrBadAnswer = errors.New("something went wrong in Moolticute answer")
	// ErrUnreachable is returned when the Moolticute daemon cannot be reached
	// or does not report the device state.
	ErrUnreachable = errors.New("moolticute is not reachable")
	// ErrNotReady is returned when no device is connected, or when it is
	// locked or in memory management mode.
	ErrNotReady = errors.New("the device is not ready")
	// ErrRefused is returned when the request was refused, not confirmed in
	// time or cancelled on the device.
	ErrRefused = errors.New("the request was refused on the device")
	// ErrAmbiguous is returned when a read failed and nothing tells whether
	// the node exists: writing would risk erasing the keys it may hold.
	ErrAmbiguous = errors.New("cannot tell whether the device holds keys")
)

// WriteUnknownError wraps the error of a write that reached Moolticute but
// got no answer: the device may hold the new data. It keeps the class of
// the wrapped error.
type WriteUnknownError struct{ Err error }

func (e *WriteUnknownError) Error() string {
	return e.Err.Error() + "; the write may have happened anyway: run `mc-agent public -l` (or `cli -c list`) to check"
}

func (e *WriteUnknownError) Unwrap() error { return e.Err }

// failedSilently is the reason given when Moolticute reports a failure
// without a message: it does so after a device timeout or a cancel.
const failedSilently = "the device did not confirm in time, or the request was cancelled"

// Messages of sendFailedJson in Moolticute.
var (
	notReadyMessages = map[string]bool{
		"No device connected":                 true,
		"Device is in memory management mode": true,
	}
	requestErrorMessages = map[string]bool{
		"context is empty":                       true,
		"node_data is empty":                     true,
		"data is too big to be stored in device": true,
	}
)

// Client opens one websocket connection per request.
type Client struct {
	URL string
	// Progress, when set, receives each raw progress message as one line;
	// the Moolticute GUI reads them from the agent output.
	Progress io.Writer
	Dialer   *websocket.Dialer
	// Timeout bounds each read or write, device prompts included. Zero
	// leaves the limit to the context.
	Timeout time.Duration
	// HandshakeTimeout bounds the wait for the device state that Moolticute
	// pushes on connection.
	HandshakeTimeout time.Duration
	// ProbeTimeout bounds the whole check that a node is missing:
	// data_node_exists, which older Moolticute versions never answer, and
	// the CacheInterval between the two files cache lists.
	ProbeTimeout time.Duration
	// CacheInterval is the least delay between the two files cache lists
	// that must agree before a node is taken as missing.
	CacheInterval time.Duration
}

// GetDataNode reads a data node. found is false only when the device proves
// the node does not exist; a failed read that proves nothing is ErrAmbiguous.
func (c *Client) GetDataNode(ctx context.Context, service string) (nodeData string, found bool, err error) {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	s, err := c.open(ctx)
	if err != nil {
		return "", false, err
	}
	defer s.close()

	data, err := s.roundTripUntil(request{Msg: msgGet, Data: msgData{Service: service}}, time.Time{})
	if err != nil {
		return "", false, err
	}
	if !data.Failed {
		return data.NodeData, true, nil
	}
	msg := data.ErrorMessage
	slog.Debug("moolticute: read failed", "service", service, "error", msg)
	switch {
	case notReadyMessages[msg]:
		return "", false, fmt.Errorf("%w: %s", ErrNotReady, msg)
	case msg == "":
		return "", false, fmt.Errorf("%w: reading the keys failed: %s", ErrRefused, failedSilently)
	case requestErrorMessages[msg]:
		return "", false, fmt.Errorf("moolticute: read data node: %s", msg)
	}
	if s.hw != hwBLE {
		return "", false, fmt.Errorf("%w: %s (only a Mooltipass BLE tells a missing node from a refused read)", ErrAmbiguous, msg)
	}
	if err := s.probe(service, msg); err != nil {
		return "", false, err
	}
	return "", false, nil
}

// probe asks a Mooltipass BLE whether the node exists, which shows no prompt.
// It returns nil only when the node is proven missing.
func (s *session) probe(service, readErr string) error {
	deadline := time.Now().Add(s.c.probeTimeout())
	data, err := s.roundTripUntil(request{Msg: msgExists, Data: msgData{Service: service}}, deadline)
	switch {
	case errors.Is(err, errReadTimeout):
		return fmt.Errorf("%w: %s (no answer to %s)", ErrAmbiguous, readErr, msgExists)
	case err != nil:
		return err
	case data.Failed:
		if notReadyMessages[data.ErrorMessage] {
			return fmt.Errorf("%w: %s", ErrNotReady, data.ErrorMessage)
		}
		return fmt.Errorf("%w: %s (%s failed: %q)", ErrAmbiguous, readErr, msgExists, data.ErrorMessage)
	case data.Exists == nil:
		return fmt.Errorf("%w: %s (%s gave no answer)", ErrAmbiguous, readErr, msgExists)
	case *data.Exists:
		return fmt.Errorf("%w: the keys exist but could not be read: %s", ErrRefused, readErr)
	}
	// The device also answers exists:false when the check itself fails.
	why, err := s.checkFilesCache(service, deadline)
	if err != nil {
		return err
	}
	if why != "" {
		return fmt.Errorf("%w: %s (%s)", ErrAmbiguous, readErr, why)
	}
	slog.Debug("moolticute: data node does not exist", "service", service)
	return nil
}

// checkFilesCache returns "" when two files cache lists, at least
// CacheInterval apart, are in sync, agree and lack the service; otherwise
// why the node may exist. While Moolticute fetches the file names the list
// is empty or partial yet in sync; it pushes the list once the fetch ends,
// so an unrequested list starts the comparison over.
func (s *session) checkFilesCache(service string, deadline time.Time) (string, error) {
	interval := s.c.cacheInterval()
	// Lists carry no client_id: the first list received while one is
	// pending is taken as the answer.
	pending := 0
	var base map[string]bool
	var baseAt time.Time
	for {
		wait := deadline
		if pending == 0 {
			at := baseAt.Add(interval)
			if base == nil || !time.Now().Before(at) {
				if err := s.send(&request{Msg: msgCache}); err != nil {
					return "", err
				}
				pending++
			} else if at.Before(deadline) {
				wait = at
			}
		}
		resp, err := s.next(wait)
		if errors.Is(err, errReadTimeout) {
			if wait.Before(deadline) {
				continue
			}
			return "no stable files cache list in time", nil
		}
		if err != nil {
			return "", err
		}
		if err := s.ready(); err != nil {
			return "", fmt.Errorf("%w (while waiting for %s)", err, msgFiles)
		}
		if resp.Msg != msgFiles {
			continue
		}
		requested := pending > 0
		if requested {
			pending--
		}
		names, why := cacheNames(resp, service)
		switch {
		case why != "":
			return why, nil
		case base == nil || !requested:
			base, baseAt = names, time.Now()
		case !sameNames(base, names):
			return "the files cache list changed", nil
		default:
			return "", nil
		}
	}
}

func cacheNames(resp *response, service string) (map[string]bool, string) {
	if resp.Sync == nil || !*resp.Sync {
		return nil, "the files cache is not in sync"
	}
	var files []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(resp.Data, &files); err != nil {
		return nil, "unreadable files cache list"
	}
	names := make(map[string]bool, len(files))
	for _, f := range files {
		// Moolticute stores the service name in lower case.
		if strings.EqualFold(f.Name, service) {
			return nil, "the files cache lists the node"
		}
		names[f.Name] = true
	}
	return names, ""
}

func sameNames(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for n := range a {
		if !b[n] {
			return false
		}
	}
	return true
}

// SetDataNode writes a data node.
func (c *Client) SetDataNode(ctx context.Context, service, nodeData string) error {
	ctx, cancel := c.withTimeout(ctx)
	defer cancel()
	s, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer s.close()

	req := request{Msg: msgSet, Data: msgData{Service: service, NodeData: nodeData}}
	if err := s.send(&req); err != nil {
		return err
	}
	data, err := s.await(&req, time.Time{})
	if err != nil {
		return &WriteUnknownError{Err: err}
	}
	if !data.Failed {
		return nil
	}
	msg := data.ErrorMessage
	switch {
	case notReadyMessages[msg]:
		return fmt.Errorf("%w: %s", ErrNotReady, msg)
	case msg == "":
		return fmt.Errorf("%w: writing the keys failed: %s", ErrRefused, failedSilently)
	}
	return fmt.Errorf("error setting node data in moolticute: %s", msg)
}

func (c *Client) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if c.Timeout > 0 {
		return context.WithTimeout(ctx, c.Timeout)
	}
	return context.WithCancel(ctx)
}

func (c *Client) handshakeTimeout() time.Duration {
	if c.HandshakeTimeout > 0 {
		return c.HandshakeTimeout
	}
	return DefaultHandshakeTimeout
}

func (c *Client) probeTimeout() time.Duration {
	if c.ProbeTimeout > 0 {
		return c.ProbeTimeout
	}
	return DefaultProbeTimeout
}

func (c *Client) cacheInterval() time.Duration {
	if c.CacheInterval > 0 {
		return c.CacheInterval
	}
	return DefaultCacheInterval
}

var errReadTimeout = errors.New("moolticute: no answer in time")

// session is one websocket connection and the device state Moolticute
// pushed on it.
type session struct {
	c    *Client
	ctx  context.Context
	conn *websocket.Conn
	stop func() bool

	hw     string
	status string
	gone   bool
	mmm    bool
	// mmmKnown is set by the first memorymgmt_changed.
	mmmKnown bool

	// A gorilla read that times out breaks the connection for good, so one
	// goroutine reads and next waits on it with its own deadline.
	frames  chan frame
	done    chan struct{}
	readErr error
}

type frame struct {
	raw []byte
	err error
}

// open connects and waits for the device state, so that nothing is sent to
// a device that is not ready.
func (c *Client) open(ctx context.Context) (*session, error) {
	url := c.URL
	if url == "" {
		return nil, errors.New("moolticute: no URL configured")
	}
	dialer := c.Dialer
	if dialer == nil {
		dialer = websocket.DefaultDialer
	}
	slog.Debug("moolticute: connecting", "url", url)
	conn, _, err := dialer.DialContext(ctx, url, nil)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("moolticute: dial %s: %w", url, ctx.Err())
		}
		return nil, fmt.Errorf("%w: dial %s: %w", ErrUnreachable, url, err)
	}
	conn.SetReadLimit(readLimit)
	s := &session{c: c, ctx: ctx, conn: conn, frames: make(chan frame), done: make(chan struct{})}
	go s.read()
	// The websocket API has no context support: unblock a pending read on cancel.
	s.stop = context.AfterFunc(ctx, func() { _ = conn.Close() })

	// Moolticute sends version_changed, then mp_connected, status_changed and
	// memorymgmt_changed, or only mp_disconnected, to every new connection.
	deadline := time.Now().Add(c.handshakeTimeout())
	for !s.gone && s.status == "" {
		if _, err := s.next(deadline); err != nil {
			s.close()
			if errors.Is(err, errReadTimeout) {
				return nil, fmt.Errorf("%w: it did not report the device state", ErrUnreachable)
			}
			return nil, err
		}
	}
	if !s.gone && s.status == statusUnlocked && !s.mmmKnown {
		wait := time.Now().Add(memoryModeWait)
		if wait.After(deadline) {
			wait = deadline
		}
		for !s.gone && !s.mmmKnown {
			if _, err := s.next(wait); err != nil {
				if errors.Is(err, errReadTimeout) {
					break
				}
				s.close()
				return nil, err
			}
		}
	}
	if err := s.ready(); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func (s *session) close() {
	close(s.done)
	s.stop()
	_ = s.conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
	_ = s.conn.Close()
}

func (s *session) ready() error {
	switch {
	case s.gone:
		return fmt.Errorf("%w: no device connected", ErrNotReady)
	case s.mmm:
		return fmt.Errorf("%w: the device is in memory management mode", ErrNotReady)
	case s.status != statusUnlocked:
		return fmt.Errorf("%w: device status is %s", ErrNotReady, s.status)
	}
	return nil
}

// roundTripUntil sends req and returns the data of its answer. A zero
// deadline waits as long as the context allows.
func (s *session) roundTripUntil(req request, deadline time.Time) (*msgData, error) {
	if err := s.send(&req); err != nil {
		return nil, err
	}
	return s.await(&req, deadline)
}

func (s *session) send(req *request) error {
	req.ClientID = uuid.NewString()
	if err := s.conn.WriteJSON(req); err != nil {
		if s.ctx.Err() != nil {
			return fmt.Errorf("moolticute: %w", s.ctx.Err())
		}
		return fmt.Errorf("%w: write: %w", ErrUnreachable, err)
	}
	return nil
}

// await returns the data of the answer to req, sent before.
func (s *session) await(req *request, deadline time.Time) (*msgData, error) {
	for {
		resp, err := s.next(deadline)
		if err != nil {
			return nil, err
		}
		if err := s.ready(); err != nil {
			return nil, fmt.Errorf("%w (while waiting for %s)", err, req.Msg)
		}
		if resp.Msg != req.Msg {
			continue
		}
		// Checked before failed: another client's failure says nothing about ours.
		if resp.ClientID != req.ClientID {
			return nil, ErrBadAnswer
		}
		var data msgData
		if err := json.Unmarshal(resp.Data, &data); err != nil {
			return nil, fmt.Errorf("moolticute: unmarshal data: %w", err)
		}
		return &data, nil
	}
}

func (s *session) read() {
	for {
		_, raw, err := s.conn.ReadMessage()
		select {
		case s.frames <- frame{raw: raw, err: err}:
		case <-s.done:
			return
		}
		if err != nil {
			return
		}
	}
}

// receive waits for the next message until deadline; a zero deadline waits
// as long as the context allows.
func (s *session) receive(deadline time.Time) ([]byte, error) {
	if s.readErr != nil {
		return nil, s.readErr
	}
	var expired <-chan time.Time
	if !deadline.IsZero() {
		t := time.NewTimer(time.Until(deadline))
		defer t.Stop()
		expired = t.C
	}
	select {
	case f := <-s.frames:
		if f.err == nil {
			return f.raw, nil
		}
		if s.ctx.Err() != nil {
			s.readErr = fmt.Errorf("moolticute: %w", s.ctx.Err())
		} else {
			s.readErr = fmt.Errorf("%w: read: %w", ErrUnreachable, f.err)
		}
		return nil, s.readErr
	case <-expired:
		return nil, errReadTimeout
	case <-s.ctx.Done():
		return nil, fmt.Errorf("moolticute: %w", s.ctx.Err())
	}
}

// next reads one message and records the device state it carries. Raw
// messages are never logged: answers carry the node data.
func (s *session) next(deadline time.Time) (*response, error) {
	raw, err := s.receive(deadline)
	if err != nil {
		return nil, err
	}
	var resp response
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("moolticute: unmarshal: %w", err)
	}
	slog.Debug("moolticute: received", "msg", resp.Msg)

	switch resp.Msg {
	case "progress", "progress_detailed":
		if s.c.Progress != nil {
			if _, err := fmt.Fprintln(s.c.Progress, string(raw)); err != nil {
				return nil, fmt.Errorf("moolticute: write progress: %w", err)
			}
		}
	case "mp_connected":
		s.gone = false
	case "mp_disconnected":
		s.gone = true
		s.status = ""
	case "status_changed":
		var st string
		if json.Unmarshal(resp.Data, &st) == nil {
			s.status = st
			slog.Debug("moolticute: device status", "status", st)
		}
	case "memorymgmt_changed":
		var on bool
		if json.Unmarshal(resp.Data, &on) == nil {
			s.mmm, s.mmmKnown = on, true
		}
	case "version_changed":
		var v struct {
			HW string `json:"hw_version"`
		}
		if json.Unmarshal(resp.Data, &v) == nil {
			s.hw = v.HW
			slog.Debug("moolticute: device type", "hw_version", v.HW)
		}
	}
	return &resp, nil
}

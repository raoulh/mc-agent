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

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
)

// DefaultURL is the websocket of a local Moolticute daemon.
const DefaultURL = "ws://localhost:30035"

const (
	msgGet = "get_data_node"
	msgSet = "set_data_node"
)

type msgData struct {
	Service         string `json:"service,omitempty"`
	FallbackService string `json:"fallback_service,omitempty"`
	NodeData        string `json:"node_data,omitempty"`
	Failed          bool   `json:"failed,omitempty"`
	ErrorMessage    string `json:"error_message,omitempty"`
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
}

// ErrBadAnswer is returned when Moolticute answers another client's request.
var ErrBadAnswer = errors.New("something went wrong in Moolticute answer")

// Client opens one websocket connection per request.
type Client struct {
	URL string
	// Progress, when set, receives each raw progress message as one line;
	// the Moolticute GUI reads them from the agent output.
	Progress io.Writer
	Dialer   *websocket.Dialer
}

// GetDataNode reads a data node. found is false when Moolticute reports the
// node as unavailable, which is not an error.
func (c *Client) GetDataNode(ctx context.Context, service string) (nodeData string, found bool, err error) {
	data, err := c.roundTrip(ctx, request{Msg: msgGet, Data: msgData{Service: service}})
	if err != nil {
		return "", false, err
	}
	if data.Failed {
		slog.Debug("moolticute: data node not available", "service", service, "error", data.ErrorMessage)
		return "", false, nil
	}
	return data.NodeData, true, nil
}

// SetDataNode writes a data node.
func (c *Client) SetDataNode(ctx context.Context, service, nodeData string) error {
	data, err := c.roundTrip(ctx, request{Msg: msgSet, Data: msgData{Service: service, NodeData: nodeData}})
	if err != nil {
		return err
	}
	if data.Failed {
		return fmt.Errorf("error setting node data in moolticute: %s", data.ErrorMessage)
	}
	return nil
}

func (c *Client) roundTrip(ctx context.Context, req request) (*msgData, error) {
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
		return nil, fmt.Errorf("moolticute: dial %s: %w", url, err)
	}
	defer conn.Close()
	defer func() {
		_ = conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
	}()

	// The websocket API has no context support: unblock a pending read on cancel.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	req.ClientID = uuid.NewString()
	if err := conn.WriteJSON(req); err != nil {
		return nil, fmt.Errorf("moolticute: write: %w", err)
	}

	for {
		_, raw, err := conn.ReadMessage()
		if err != nil {
			if ctx.Err() != nil {
				return nil, fmt.Errorf("moolticute: %w", ctx.Err())
			}
			return nil, fmt.Errorf("moolticute: read: %w", err)
		}
		slog.Debug("moolticute: received", "msg", string(raw))

		var resp response
		if err := json.Unmarshal(raw, &resp); err != nil {
			return nil, fmt.Errorf("moolticute: unmarshal: %w", err)
		}
		if (resp.Msg == "progress" || resp.Msg == "progress_detailed") && c.Progress != nil {
			if _, err := fmt.Fprintln(c.Progress, string(raw)); err != nil {
				return nil, fmt.Errorf("moolticute: write progress: %w", err)
			}
		}
		if resp.Msg != req.Msg {
			continue
		}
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

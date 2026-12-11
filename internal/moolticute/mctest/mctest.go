// Package mctest is an in-memory Moolticute daemon for tests. It answers
// get_data_node and set_data_node like the real WSServerCon.
package mctest

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gorilla/websocket"
)

// maxSSHSize mirrors MP_MAX_SSH_SIZE in Moolticute.
const maxSSHSize = 50 * 1024

// Server is a fake Moolticute websocket daemon.
type Server struct {
	srv *httptest.Server

	mu        sync.Mutex
	nodes     map[string]string
	failWith  *string
	preamble  []string
	badClient bool
	silent    bool
	received  []string
	requests  []string
}

// New starts a server that is closed with the test.
func New(t testing.TB) *Server {
	s := &Server{nodes: map[string]string{}}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.srv.Close)
	return s
}

// URL is the websocket URL of the server.
func (s *Server) URL() string { return "ws" + strings.TrimPrefix(s.srv.URL, "http") }

// SetNode stores node_data for a service.
func (s *Server) SetNode(service, nodeData string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nodes[service] = nodeData
}

// ClearNode removes a service: get_data_node then fails, as on a device
// without that node.
func (s *Server) ClearNode(service string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.nodes, service)
}

// Node returns the stored node_data of a service.
func (s *Server) Node(service string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.nodes[service]
	return d, ok
}

// FailWith makes every request fail with this error message.
func (s *Server) FailWith(msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failWith = &msg
}

// Succeed undoes FailWith.
func (s *Server) Succeed() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failWith = nil
}

// Preamble sets raw messages sent before each answer.
func (s *Server) Preamble(msgs ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.preamble = msgs
}

// WrongClientID makes answers carry another client_id.
func (s *Server) WrongClientID(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.badClient = on
}

// Silent makes the server never answer the request itself.
func (s *Server) Silent(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.silent = on
}

// Received returns the node_data of every set_data_node received, in order.
func (s *Server) Received() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.received...)
}

// Requests returns the msg of every request received, in order.
func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

// Progress is a raw progress message.
func Progress(text string) string {
	return `{"msg":"progress","data":{"progress_total":100,"progress_current":50,"progress_message":` + quote(text) + `}}`
}

// StatusChanged is a raw status_changed message.
func StatusChanged(status string) string {
	return `{"msg":"status_changed","data":` + quote(status) + `}`
}

// MPDisconnected is a raw mp_disconnected message.
func MPDisconnected() string { return `{"msg":"mp_disconnected"}` }

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

var upgrader = websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	for {
		_, raw, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var req struct {
			Msg      string                 `json:"msg"`
			ClientID string                 `json:"client_id"`
			Data     map[string]interface{} `json:"data"`
		}
		if json.Unmarshal(raw, &req) != nil {
			return
		}
		for _, m := range s.answer(req.Msg, req.ClientID, req.Data) {
			if err := conn.WriteMessage(websocket.TextMessage, []byte(m)); err != nil {
				return
			}
		}
	}
}

func (s *Server) answer(msg, clientID string, in map[string]interface{}) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, msg)
	out := append([]string(nil), s.preamble...)
	if s.silent {
		return out
	}
	if s.badClient {
		clientID = "not-" + clientID
	}
	service, _ := in["service"].(string)
	nodeData, _ := in["node_data"].(string)

	reply := func(data map[string]interface{}) []string {
		b, _ := json.Marshal(map[string]interface{}{"msg": msg, "client_id": clientID, "data": data})
		return append(out, string(b))
	}
	failed := func(errMsg string) []string {
		return reply(map[string]interface{}{"failed": true, "error_message": errMsg})
	}
	if s.failWith != nil {
		return failed(*s.failWith)
	}

	switch msg {
	case "get_data_node":
		d, ok := s.nodes[service]
		if !ok {
			return failed("Failed to read data node")
		}
		return reply(map[string]interface{}{"service": service, "node_data": d})
	case "set_data_node":
		s.received = append(s.received, nodeData)
		dec, _ := base64.StdEncoding.DecodeString(nodeData)
		if len(dec) == 0 {
			return failed("node_data is empty")
		}
		if len(dec) > maxSSHSize {
			return failed("data is too big to be stored in device")
		}
		s.nodes[service] = nodeData
		return reply(map[string]interface{}{"service": service, "is_file": true})
	}
	return out
}

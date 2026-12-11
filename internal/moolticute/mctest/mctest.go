// Package mctest is an in-memory Moolticute daemon for tests. It answers
// get_data_node, set_data_node, data_node_exists and list_files_cache like
// the real WSServerCon, and pushes the device state on each new connection.
// By default the device is an unlocked Mooltipass BLE.
package mctest

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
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

	hw          string
	status      string
	memoryMode  bool
	noMemMgmt   bool
	unplugged   bool
	mute        bool
	refuse      bool
	noExists    bool
	unplugOnReq bool
	hangUpOnReq bool

	cache       *filesCache
	cacheSilent bool
	fetch       *filesCache
	fetchPush   bool
}

type filesCache struct {
	sync  bool
	names []string
}

// New starts a server that is closed with the test.
func New(t testing.TB) *Server {
	s := &Server{nodes: map[string]string{}, hw: "ble", status: "Unlocked"}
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
// without that node, and data_node_exists answers false.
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

// SetHardware sets the hw_version pushed on connection: "ble" for a
// Mooltipass BLE, anything else for a device that cannot prove a node is
// missing.
func (s *Server) SetHardware(hw string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hw = hw
}

// SetStatus sets the device status pushed on connection, e.g. "Locked".
func (s *Server) SetStatus(status string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status = status
}

// SetMemoryMode puts the device in memory management mode.
func (s *Server) SetMemoryMode(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.memoryMode = on
}

// NoMemoryMgmt leaves memorymgmt_changed out of the greeting, as some
// Moolticute versions do.
func (s *Server) NoMemoryMgmt(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.noMemMgmt = on
}

// Unplug makes the daemon report no device connected.
func (s *Server) Unplug(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unplugged = on
}

// Mute makes the daemon push no device state on connection.
func (s *Server) Mute(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mute = on
}

// Refuse makes the user refuse every prompt: reads fail like a missing node
// and writes fail, as on the real device.
func (s *Server) Refuse(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refuse = on
}

// NoExists makes the daemon ignore data_node_exists, like Moolticute
// versions that predate it.
func (s *Server) NoExists(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.noExists = on
}

// UnplugOnRequest makes the device disconnect instead of answering
// get_data_node and set_data_node.
func (s *Server) UnplugOnRequest(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unplugOnReq = on
}

// SetFilesCache sets the answer to list_files_cache. Without it, a BLE lists
// its nodes in lower case, in sync, and other devices an empty list out of
// sync.
func (s *Server) SetFilesCache(sync bool, names ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cache = &filesCache{sync: sync, names: names}
}

// FetchFilesCache makes the next list_files_cache answer list only partial,
// in sync, as while Moolticute fetches the file names. With push, the fetch
// then ends and the full list is pushed unrequested, as filesCacheChanged
// does; without it, later answers give the full list.
func (s *Server) FetchFilesCache(push bool, partial ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fetch = &filesCache{sync: true, names: partial}
	s.fetchPush = push
}

// SilentFilesCache makes the daemon ignore list_files_cache, as Moolticute
// does when the device is not unlocked.
func (s *Server) SilentFilesCache(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cacheSilent = on
}

// HangUpOnRequest makes the daemon close the connection instead of answering
// get_data_node and set_data_node.
func (s *Server) HangUpOnRequest(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hangUpOnReq = on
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

// FilesCacheList is a raw files_cache_list message.
func FilesCacheList(sync bool, names ...string) string {
	files := make([]map[string]string, 0, len(names))
	for _, n := range names {
		files = append(files, map[string]string{"name": n})
	}
	b, _ := json.Marshal(map[string]interface{}{"msg": "files_cache_list", "sync": sync, "data": files})
	return string(b)
}

// MPDisconnected is a raw mp_disconnected message.
func MPDisconnected() string { return `{"msg":"mp_disconnected"}` }

// MemoryMgmtChanged is a raw memorymgmt_changed message.
func MemoryMgmtChanged(on bool) string {
	return fmt.Sprintf(`{"msg":"memorymgmt_changed","data":%t}`, on)
}

// Messages of a failed read on the real device: a missing node and a
// refused prompt give the same one.
const (
	ReadFailed  = "failed to select context on device"
	WriteFailed = "writing data to device failed"
)

func (s *Server) filesCache() filesCache {
	if s.cache != nil {
		return *s.cache
	}
	if s.hw != "ble" {
		return filesCache{}
	}
	c := filesCache{sync: true}
	for name := range s.nodes {
		c.names = append(c.names, strings.ToLower(name))
	}
	sort.Strings(c.names)
	return c
}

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
	for _, m := range s.greeting() {
		if err := conn.WriteMessage(websocket.TextMessage, []byte(m)); err != nil {
			return
		}
	}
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
		msgs := s.answer(req.Msg, req.ClientID, req.Data)
		if s.hangsUp(req.Msg) {
			return
		}
		for _, m := range msgs {
			if err := conn.WriteMessage(websocket.TextMessage, []byte(m)); err != nil {
				return
			}
		}
	}
}

func (s *Server) hangsUp(msg string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hangUpOnReq && (msg == "get_data_node" || msg == "set_data_node")
}

func (s *Server) greeting() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mute {
		return nil
	}
	out := []string{`{"msg":"version_changed","data":{"hw_version":` + quote(s.hw) + `,"main_mcu_version":"1"}}`}
	if s.unplugged {
		return append(out, MPDisconnected())
	}
	out = append(out, `{"msg":"mp_connected"}`, StatusChanged(s.status))
	if s.noMemMgmt {
		return out
	}
	return append(out, MemoryMgmtChanged(s.memoryMode))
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
	// Like sendFailedJson, which leaves out an empty error_message.
	failed := func(errMsg string) []string {
		data := map[string]interface{}{"failed": true}
		if errMsg != "" {
			data["error_message"] = errMsg
		}
		return reply(data)
	}
	if msg == "set_data_node" {
		s.received = append(s.received, nodeData)
	}
	if s.failWith != nil {
		return failed(*s.failWith)
	}
	if s.unplugOnReq && (msg == "get_data_node" || msg == "set_data_node") {
		return append(out, MPDisconnected())
	}

	switch msg {
	case "get_data_node":
		d, ok := s.nodes[service]
		if !ok || s.refuse {
			return failed(ReadFailed)
		}
		return reply(map[string]interface{}{"service": service, "node_data": d})
	case "data_node_exists":
		if s.noExists {
			return out
		}
		_, ok := s.nodes[service]
		return reply(map[string]interface{}{"service": service, "exists": ok})
	case "list_files_cache":
		if s.cacheSilent || s.status != "Unlocked" && s.status != "MMMMode" {
			return out
		}
		full := s.filesCache()
		if f := s.fetch; f != nil {
			s.fetch = nil
			out = append(out, FilesCacheList(f.sync, f.names...))
			if s.fetchPush {
				out = append(out, FilesCacheList(full.sync, full.names...))
			}
			return out
		}
		return append(out, FilesCacheList(full.sync, full.names...))
	case "set_data_node":
		dec, _ := base64.StdEncoding.DecodeString(nodeData)
		if len(dec) == 0 {
			return failed("node_data is empty")
		}
		if len(dec) > maxSSHSize {
			return failed("data is too big to be stored in device")
		}
		if s.refuse {
			return failed(WriteFailed)
		}
		s.nodes[service] = nodeData
		return reply(map[string]interface{}{"service": service, "is_file": true})
	}
	return out
}

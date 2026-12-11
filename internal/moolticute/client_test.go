package moolticute_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/raoulh/mc-agent/internal/moolticute"
	"github.com/raoulh/mc-agent/internal/moolticute/mctest"
)

const svc = "Moolticute SSH Keys"

func newClient(t *testing.T) (*mctest.Server, *moolticute.Client, *bytes.Buffer) {
	t.Helper()
	srv := mctest.New(t)
	var progress bytes.Buffer
	c := &moolticute.Client{
		URL:              srv.URL(),
		Progress:         &progress,
		HandshakeTimeout: 2 * time.Second,
		ProbeTimeout:     time.Second,
		CacheInterval:    50 * time.Millisecond,
	}
	return srv, c, &progress
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return c
}

func TestGetSet(t *testing.T) {
	srv, c, _ := newClient(t)
	if _, found, err := c.GetDataNode(ctx(t), svc); err != nil || found {
		t.Fatalf("absent node on a BLE: found %v, err %v", found, err)
	}
	if err := c.SetDataNode(ctx(t), svc, "AAEC"); err != nil {
		t.Fatal(err)
	}
	if got := srv.Received(); len(got) != 1 || got[0] != "AAEC" {
		t.Fatalf("received %v", got)
	}
	d, found, err := c.GetDataNode(ctx(t), svc)
	if err != nil || !found || d != "AAEC" {
		t.Fatalf("got %q %v %v", d, found, err)
	}
}

// Each failure must come out as an error of the right kind, never as a
// missing node, which the callers would overwrite.
func TestGetClassification(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*mctest.Server)
		want  error
		reqs  []string
	}{
		{"missing on BLE", func(*mctest.Server) {}, nil, []string{"get_data_node", "data_node_exists", "list_files_cache", "list_files_cache"}},
		{"refused on BLE", func(s *mctest.Server) { s.SetNode(svc, "AAEC"); s.Refuse(true) },
			moolticute.ErrRefused, []string{"get_data_node", "data_node_exists"}},
		{"missing on Mini", func(s *mctest.Server) { s.SetHardware("mini") },
			moolticute.ErrAmbiguous, []string{"get_data_node"}},
		{"refused on Mini", func(s *mctest.Server) { s.SetHardware("mini"); s.SetNode(svc, "AAEC"); s.Refuse(true) },
			moolticute.ErrAmbiguous, []string{"get_data_node"}},
		{"no data_node_exists", func(s *mctest.Server) { s.NoExists(true) },
			moolticute.ErrAmbiguous, []string{"get_data_node", "data_node_exists"}},
		{"locked", func(s *mctest.Server) { s.SetStatus("Locked") }, moolticute.ErrNotReady, nil},
		{"no card", func(s *mctest.Server) { s.SetStatus("NoCardInserted") }, moolticute.ErrNotReady, nil},
		{"memory mode", func(s *mctest.Server) { s.SetMemoryMode(true) }, moolticute.ErrNotReady, nil},
		{"memory mode status only", func(s *mctest.Server) { s.NoMemoryMgmt(true); s.SetStatus("MMMMode") },
			moolticute.ErrNotReady, nil},
		{"unplugged", func(s *mctest.Server) { s.Unplug(true) }, moolticute.ErrNotReady, nil},
		{"unplugged during request", func(s *mctest.Server) { s.SetNode(svc, "AAEC"); s.UnplugOnRequest(true) },
			moolticute.ErrNotReady, []string{"get_data_node"}},
		{"locked during request", func(s *mctest.Server) { s.SetNode(svc, "AAEC"); s.Preamble(mctest.StatusChanged("Locked")) },
			moolticute.ErrNotReady, []string{"get_data_node"}},
		{"memory mode during request", func(s *mctest.Server) { s.SetNode(svc, "AAEC"); s.Preamble(mctest.MemoryMgmtChanged(true)) },
			moolticute.ErrNotReady, []string{"get_data_node"}},
		{"daemon without device", func(s *mctest.Server) { s.FailWith("No device connected") },
			moolticute.ErrNotReady, []string{"get_data_node"}},
		{"failed without message", func(s *mctest.Server) { s.SetNode(svc, "AAEC"); s.FailWith("") },
			moolticute.ErrRefused, []string{"get_data_node"}},
		{"foreign client_id", func(s *mctest.Server) { s.WrongClientID(true); s.FailWith("not for you") },
			moolticute.ErrBadAnswer, []string{"get_data_node"}},
		{"no device state", func(s *mctest.Server) { s.Mute(true) }, moolticute.ErrUnreachable, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, c, _ := newClient(t)
			if tt.name == "no device state" {
				c.HandshakeTimeout = 100 * time.Millisecond
			}
			if tt.name == "no data_node_exists" {
				c.ProbeTimeout = 200 * time.Millisecond
			}
			tt.setup(srv)
			d, found, err := c.GetDataNode(ctx(t), svc)
			if found || d != "" {
				t.Fatalf("found %v %q", found, d)
			}
			if tt.want == nil && err != nil || tt.want != nil && !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
			if got := srv.Requests(); strings.Join(got, ",") != strings.Join(tt.reqs, ",") {
				t.Fatalf("requests %v, want %v", got, tt.reqs)
			}
		})
	}
}

func TestSetClassification(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*mctest.Server)
		want  error
		sent  bool
	}{
		{"refused", func(s *mctest.Server) { s.Refuse(true) }, nil, true},
		{"failed without message", func(s *mctest.Server) { s.FailWith("") }, moolticute.ErrRefused, true},
		{"locked", func(s *mctest.Server) { s.SetStatus("Locked") }, moolticute.ErrNotReady, false},
		{"memory mode", func(s *mctest.Server) { s.SetMemoryMode(true) }, moolticute.ErrNotReady, false},
		{"memory mode status only", func(s *mctest.Server) { s.NoMemoryMgmt(true); s.SetStatus("MMMMode") },
			moolticute.ErrNotReady, false},
		{"unplugged", func(s *mctest.Server) { s.Unplug(true) }, moolticute.ErrNotReady, false},
		{"unplugged during request", func(s *mctest.Server) { s.UnplugOnRequest(true) }, moolticute.ErrNotReady, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, c, _ := newClient(t)
			tt.setup(srv)
			err := c.SetDataNode(ctx(t), svc, "AAEC")
			if err == nil || tt.want != nil && !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
			if sent := len(srv.Requests()) > 0; sent != tt.sent {
				t.Fatalf("request sent %v, want %v", sent, tt.sent)
			}
			if _, ok := srv.Node(svc); ok {
				t.Fatal("node written")
			}
		})
	}
}

func TestSetFailureCarriesMessage(t *testing.T) {
	srv, c, _ := newClient(t)
	srv.FailWith("user refused")
	err := c.SetDataNode(ctx(t), svc, "AAEC")
	if err == nil || !strings.Contains(err.Error(), "user refused") {
		t.Fatalf("got %v", err)
	}
	if _, found, err := c.GetDataNode(ctx(t), svc); !errors.Is(err, moolticute.ErrAmbiguous) || found {
		t.Fatalf("failed get: found %v, err %v", found, err)
	}
}

func TestSetRejectsEmptyNode(t *testing.T) {
	_, c, _ := newClient(t)
	if err := c.SetDataNode(ctx(t), svc, ""); err == nil || !strings.Contains(err.Error(), "node_data is empty") {
		t.Fatalf("got %v", err)
	}
}

func TestInterleavedMessages(t *testing.T) {
	srv, c, progress := newClient(t)
	srv.SetNode(svc, "AAEC")
	srv.Preamble(mctest.Progress("working"), mctest.StatusChanged("Unlocked"), `{"msg":"param_changed","data":{}}`)
	d, found, err := c.GetDataNode(ctx(t), svc)
	if err != nil || !found || d != "AAEC" {
		t.Fatalf("got %q %v %v", d, found, err)
	}
	want := mctest.Progress("working") + "\n"
	if progress.String() != want {
		t.Fatalf("progress output %q, want %q", progress.String(), want)
	}
}

func TestNoProgressWriter(t *testing.T) {
	srv, c, _ := newClient(t)
	c.Progress = nil
	srv.Preamble(mctest.Progress("working"))
	if err := c.SetDataNode(ctx(t), svc, "AAEC"); err != nil {
		t.Fatal(err)
	}
}

func TestWrongClientIDBeforeFailed(t *testing.T) {
	srv, c, _ := newClient(t)
	srv.WrongClientID(true)
	srv.FailWith("not for you")
	if _, _, err := c.GetDataNode(ctx(t), svc); !errors.Is(err, moolticute.ErrBadAnswer) {
		t.Fatalf("got %v", err)
	}
	if err := c.SetDataNode(ctx(t), svc, "AAEC"); !errors.Is(err, moolticute.ErrBadAnswer) {
		t.Fatalf("got %v", err)
	}
}

func TestContextCancelsWait(t *testing.T) {
	srv, c, _ := newClient(t)
	srv.Silent(true)
	cx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, _, err := c.GetDataNode(cx, svc); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
}

func TestClientTimeout(t *testing.T) {
	srv, c, _ := newClient(t)
	srv.Silent(true)
	c.Timeout = 100 * time.Millisecond
	if err := c.SetDataNode(context.Background(), svc, "AAEC"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
}

func TestDialErrorAndMissingURL(t *testing.T) {
	_, c, _ := newClient(t)
	c.URL = "ws://127.0.0.1:1"
	if _, _, err := c.GetDataNode(ctx(t), svc); !errors.Is(err, moolticute.ErrUnreachable) {
		t.Fatalf("dial error: got %v", err)
	}
	c.URL = ""
	if err := c.SetDataNode(ctx(t), svc, "AAEC"); err == nil {
		t.Fatal("empty URL accepted")
	}
}

func TestDebugLogHidesNodeData(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })

	srv, c, _ := newClient(t)
	const nodeData = "U0VDUkVUU0VDUkVU" // a marker to find in the logs, not a credential
	srv.SetNode(svc, nodeData)
	if _, _, err := c.GetDataNode(ctx(t), svc); err != nil {
		t.Fatal(err)
	}
	if err := c.SetDataNode(ctx(t), svc, nodeData); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "get_data_node") {
		t.Fatalf("nothing logged: %q", logs.String())
	}
	if strings.Contains(logs.String(), nodeData) {
		t.Fatalf("node data in the logs: %q", logs.String())
	}
}

// Some Moolticute versions never send memorymgmt_changed: the client waits
// for it briefly, then works on the same connection.
func TestWithoutMemoryMgmtChanged(t *testing.T) {
	srv, c, _ := newClient(t)
	srv.NoMemoryMgmt(true)
	if err := c.SetDataNode(ctx(t), svc, "AAEC"); err != nil {
		t.Fatal(err)
	}
	d, found, err := c.GetDataNode(ctx(t), svc)
	if err != nil || !found || d != "AAEC" {
		t.Fatalf("got %q %v %v", d, found, err)
	}
	if got := srv.Requests(); strings.Join(got, ",") != "set_data_node,get_data_node" {
		t.Fatalf("requests %v", got)
	}
}

// A missing node is proven only by data_node_exists and two equal files
// cache lists in sync without it; anything else must stay ambiguous, so that
// no caller writes over keys it could not read.
func TestProofOfAbsence(t *testing.T) {
	const other = "another service"
	twoLists := []string{"get_data_node", "data_node_exists", "list_files_cache", "list_files_cache"}
	tests := []struct {
		name  string
		setup func(*mctest.Server, *moolticute.Client)
		want  error
		reqs  []string
	}{
		{"empty cache", func(*mctest.Server, *moolticute.Client) {}, nil, twoLists},
		{"other names only", func(s *mctest.Server, _ *moolticute.Client) { s.SetNode(other, "AAEC") }, nil, twoLists},
		{"fetch then push", func(s *mctest.Server, _ *moolticute.Client) { s.SetNode(other, "AAEC"); s.FetchFilesCache(true) },
			nil, twoLists},
		{"name in the cache", func(s *mctest.Server, _ *moolticute.Client) { s.SetFilesCache(true, other, "moolticute ssh keys") },
			moolticute.ErrAmbiguous, []string{"get_data_node", "data_node_exists", "list_files_cache"}},
		{"cache not in sync", func(s *mctest.Server, _ *moolticute.Client) { s.SetFilesCache(false) },
			moolticute.ErrAmbiguous, []string{"get_data_node", "data_node_exists", "list_files_cache"}},
		{"fetch in progress", func(s *mctest.Server, _ *moolticute.Client) { s.SetNode(other, "AAEC"); s.FetchFilesCache(false) },
			moolticute.ErrAmbiguous, twoLists},
		{"partial list then push", func(s *mctest.Server, _ *moolticute.Client) {
			s.SetFilesCache(true, other, "moolticute ssh keys")
			s.FetchFilesCache(true, other)
		}, moolticute.ErrAmbiguous, []string{"get_data_node", "data_node_exists", "list_files_cache"}},
		{"silent cache", func(s *mctest.Server, c *moolticute.Client) {
			s.SilentFilesCache(true)
			c.ProbeTimeout = 200 * time.Millisecond
		},
			moolticute.ErrAmbiguous, []string{"get_data_node", "data_node_exists", "list_files_cache"}},
		{"interval past the deadline", func(_ *mctest.Server, c *moolticute.Client) {
			c.ProbeTimeout = 200 * time.Millisecond
			c.CacheInterval = 500 * time.Millisecond
		}, moolticute.ErrAmbiguous, []string{"get_data_node", "data_node_exists", "list_files_cache"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, c, _ := newClient(t)
			tt.setup(srv, c)
			d, found, err := c.GetDataNode(ctx(t), svc)
			if found || d != "" {
				t.Fatalf("found %v %q", found, d)
			}
			if tt.want == nil && err != nil || tt.want != nil && !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
			if got := srv.Requests(); strings.Join(got, ",") != strings.Join(tt.reqs, ",") {
				t.Fatalf("requests %v, want %v", got, tt.reqs)
			}
		})
	}
}

// Right after the BLE connects, Moolticute lists the files it is still
// fetching: the two lists must be a full interval apart.
func TestProofOfAbsenceWaitsTheInterval(t *testing.T) {
	srv, c, _ := newClient(t)
	c.ProbeTimeout, c.CacheInterval = 0, 0
	start := time.Now()
	if _, found, err := c.GetDataNode(ctx(t), svc); err != nil || found {
		t.Fatalf("found %v, err %v", found, err)
	}
	if d := time.Since(start); d < moolticute.DefaultCacheInterval {
		t.Fatalf("proven after %v", d)
	}

	srv.SetNode(svc, "AAEC")
	start = time.Now()
	if _, found, err := c.GetDataNode(ctx(t), svc); err != nil || !found {
		t.Fatalf("found %v, err %v", found, err)
	}
	if d := time.Since(start); d >= moolticute.DefaultCacheInterval {
		t.Fatalf("present node read in %v", d)
	}
}

// Once set_data_node is sent, only an explicit answer tells what happened.
func TestSetOutcomeUnknown(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*mctest.Server, *moolticute.Client)
		want  error
	}{
		{"locked", func(s *mctest.Server, _ *moolticute.Client) { s.Preamble(mctest.StatusChanged("Locked")) }, moolticute.ErrNotReady},
		{"unplugged", func(s *mctest.Server, _ *moolticute.Client) { s.UnplugOnRequest(true) }, moolticute.ErrNotReady},
		{"connection lost", func(s *mctest.Server, _ *moolticute.Client) { s.HangUpOnRequest(true) }, moolticute.ErrUnreachable},
		{"timeout", func(s *mctest.Server, c *moolticute.Client) { s.Silent(true); c.Timeout = 100 * time.Millisecond },
			context.DeadlineExceeded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, c, _ := newClient(t)
			tt.setup(srv, c)
			err := c.SetDataNode(ctx(t), svc, "AAEC")
			var unknown *moolticute.WriteUnknownError
			if !errors.As(err, &unknown) || !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want an unknown outcome and %v", err, tt.want)
			}
			if !strings.Contains(err.Error(), "mc-agent public -l") {
				t.Fatalf("no hint to check: %v", err)
			}
		})
	}
}

func TestSetOutcomeKnown(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*mctest.Server)
	}{
		{"refused", func(s *mctest.Server) { s.Refuse(true) }},
		{"failed without message", func(s *mctest.Server) { s.FailWith("") }},
		{"locked before sending", func(s *mctest.Server) { s.SetStatus("Locked") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, c, _ := newClient(t)
			tt.setup(srv)
			err := c.SetDataNode(ctx(t), svc, "AAEC")
			var unknown *moolticute.WriteUnknownError
			if err == nil || errors.As(err, &unknown) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestReadLimit(t *testing.T) {
	big := func(n int) string {
		return `{"msg":"param_changed","data":{"x":"` + strings.Repeat("a", n) + `"}}`
	}
	srv, c, _ := newClient(t)
	srv.SetNode(svc, "AAEC")
	srv.Preamble(big(3 << 20))
	if d, found, err := c.GetDataNode(ctx(t), svc); err != nil || !found || d != "AAEC" {
		t.Fatalf("3 MiB message: got %q %v %v", d, found, err)
	}
	srv.Preamble(big(5 << 20))
	if _, found, err := c.GetDataNode(ctx(t), svc); !errors.Is(err, moolticute.ErrUnreachable) || found {
		t.Fatalf("5 MiB message: found %v, err %v", found, err)
	}
}

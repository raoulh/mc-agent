package moolticute_test

import (
	"bytes"
	"context"
	"errors"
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
	return srv, &moolticute.Client{URL: srv.URL(), Progress: &progress}, &progress
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return c
}

func TestGetSet(t *testing.T) {
	srv, c, _ := newClient(t)
	if _, found, err := c.GetDataNode(ctx(t), svc); err != nil || found {
		t.Fatalf("absent node: found %v, err %v", found, err)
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

func TestSetFailureCarriesMessage(t *testing.T) {
	srv, c, _ := newClient(t)
	srv.FailWith("user refused")
	err := c.SetDataNode(ctx(t), svc, "AAEC")
	if err == nil || !strings.Contains(err.Error(), "user refused") {
		t.Fatalf("got %v", err)
	}
	if _, found, err := c.GetDataNode(ctx(t), svc); err != nil || found {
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
	srv.Preamble(mctest.Progress("working"), mctest.StatusChanged("Locked"), mctest.MPDisconnected())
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

func TestDialErrorAndMissingURL(t *testing.T) {
	_, c, _ := newClient(t)
	c.URL = "ws://127.0.0.1:1"
	if _, _, err := c.GetDataNode(ctx(t), svc); err == nil {
		t.Fatal("dial error not reported")
	}
	c.URL = ""
	if err := c.SetDataNode(ctx(t), svc, "AAEC"); err == nil {
		t.Fatal("empty URL accepted")
	}
}

//go:build windows

package pageant

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/windows"

	"github.com/raoulh/mc-agent/internal/mcagent"
	"github.com/raoulh/mc-agent/internal/moolticute"
	"github.com/raoulh/mc-agent/internal/moolticute/mctest"
	"github.com/raoulh/mc-agent/internal/store"
)

var procSendMessageW = user32.NewProc("SendMessageW")

var mappingSeq atomic.Uint32

func startWindow(t *testing.T, h Handler, warn io.Writer) *Window {
	t.Helper()
	if IsRunning() {
		t.Skip("another Pageant is running on this desktop")
	}
	w, err := Start(h, warn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := w.Close(); err != nil {
			t.Error(err)
		}
		if IsRunning() {
			t.Error("Pageant window still present after Close")
		}
	})
	return w
}

func findWindow(t *testing.T) uintptr {
	t.Helper()
	name, _ := windows.UTF16PtrFromString(windowName)
	hwnd, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(name))) //nolint:gosec // Win32 call
	return hwnd
}

// sendName sends a WM_COPYDATA naming a mapping, as PuTTY does.
func sendName(hwnd, data uintptr, name []byte) uintptr {
	cds := copyDataStruct{Data: data, Size: uint32(len(name)), Ptr: uintptr(unsafe.Pointer(&name[0]))} //nolint:gosec // Win32 call
	r, _, _ := procSendMessageW.Call(hwnd, wmCopyData, 0, uintptr(unsafe.Pointer(&cds)))               //nolint:gosec // Win32 call
	runtime.KeepAlive(name)
	return r
}

// query sends req the way PuTTY does, through a mapping of size bytes, and
// returns the WM_COPYDATA result and the start of the mapping.
func query(t *testing.T, size uint32, data uintptr, req []byte) (uintptr, []byte) {
	t.Helper()
	name := fmt.Sprintf("PageantRequest%08x%08x", os.Getpid(), mappingSeq.Add(1))
	nameW, _ := windows.UTF16PtrFromString(name)
	h, err := windows.CreateFileMapping(windows.InvalidHandle, nil, windows.PAGE_READWRITE, 0, size, nameW)
	if err != nil {
		t.Fatalf("CreateFileMapping: %v", err)
	}
	defer func() { _ = windows.CloseHandle(h) }()
	addr, err := windows.MapViewOfFile(h, windows.FILE_MAP_WRITE, 0, 0, 0)
	if err != nil {
		t.Fatalf("MapViewOfFile: %v", err)
	}
	defer func() { _ = windows.UnmapViewOfFile(addr) }()
	view := unsafe.Slice((*byte)(ptr(addr)), size) //nolint:gosec // view of the test mapping
	copy(view, req)

	hwnd := findWindow(t)
	if hwnd == 0 {
		t.Fatal("Pageant window not found")
	}
	r := sendName(hwnd, data, append([]byte(name), 0))
	return r, append([]byte(nil), view...)
}

func TestPageantList(t *testing.T) {
	data, err := os.ReadFile("../store/testdata/legacy/node_data/ed25519.b64")
	if err != nil {
		t.Fatal(err)
	}
	mc := mctest.New(t)
	mc.SetNode(store.Service, strings.TrimSpace(string(data)))
	a := mcagent.New(&moolticute.Client{URL: mc.URL()}, time.Hour)
	t.Cleanup(a.Close)
	startWindow(t, a, nil)

	for _, size := range []uint32{8 << 10, 256 << 10} {
		r, view := query(t, size, copyDataID, frame([]byte{requestIdentities}))
		if r == 0 {
			t.Fatalf("%d-byte mapping: request not answered", size)
		}
		n := binary.BigEndian.Uint32(view)
		if view[4] != identitiesAnswer || binary.BigEndian.Uint32(view[5:]) != 1 {
			t.Fatalf("unexpected reply % x", view[:9])
		}
		var reply struct {
			Count uint32
			Blob  []byte
			Rest  []byte `ssh:"rest"`
		}
		if err := ssh.Unmarshal(view[5:4+n], &reply); err != nil {
			t.Fatal(err)
		}
		if _, err := ssh.ParsePublicKey(reply.Blob); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPageantReplyTooBig(t *testing.T) {
	var warn bytes.Buffer
	startWindow(t, bigReply(8<<10), &warn)
	r, view := query(t, 8<<10, copyDataID, frame([]byte{requestIdentities}))
	if r == 0 || !bytes.Equal(view[:5], failureReply) {
		t.Fatalf("result %d, reply % x; want SSH_AGENT_FAILURE", r, view[:5])
	}
	if !strings.Contains(warn.String(), `\\.\pipe\openssh-ssh-agent`) {
		t.Fatalf("warning does not point to the named pipe: %q", warn.String())
	}
}

func TestPageantIgnoresForeignMessages(t *testing.T) {
	kr, _ := newKeyring(t)
	startWindow(t, kr, nil)
	if r, view := query(t, 8<<10, 0x1234, frame([]byte{requestIdentities})); r != 0 || view[4] != requestIdentities {
		t.Fatalf("message with another dwData answered: %d, % x", r, view[:5])
	}
	if r, _ := query(t, 8<<10, copyDataID, []byte{0, 0x10, 0, 0, 11}); r == 0 {
		t.Fatal("oversized request: SSH_AGENT_FAILURE expected")
	}
}

func TestPageantSecondStart(t *testing.T) {
	kr, _ := newKeyring(t)
	startWindow(t, kr, nil)
	if _, err := Start(kr, nil); !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("second Start = %v", err)
	}
}

func TestPageantMissingMapping(t *testing.T) {
	kr, _ := newKeyring(t)
	startWindow(t, kr, nil)
	hwnd := findWindow(t)
	if sendName(hwnd, copyDataID, []byte("PageantRequestmissing\x00")) != 0 {
		t.Fatal("request without mapping answered")
	}
}

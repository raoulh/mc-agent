//go:build windows

package pageant

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/sys/windows"
)

const (
	windowName = "Pageant"

	// copyDataID tags the WM_COPYDATA messages sent by PuTTY's agent client.
	copyDataID = 0x804e50ba

	wmDestroy  = 0x0002
	wmCopyData = 0x004A

	wsOverlappedWindow = 0x00CF0000
	wsVScroll          = 0x00200000
	cwUseDefault       = 0x80000000
	swHide             = 0
	colorWindow        = 5
	idiApplication     = 32512
	idcArrow           = 32512

	fileMapAllAccess = 0xF001F
)

var (
	user32               = windows.NewLazySystemDLL("user32.dll")
	procRegisterClassExW = user32.NewProc("RegisterClassExW")
	procCreateWindowExW  = user32.NewProc("CreateWindowExW")
	procShowWindow       = user32.NewProc("ShowWindow")
	procFindWindowW      = user32.NewProc("FindWindowW")
	procDefWindowProcW   = user32.NewProc("DefWindowProcW")
	procGetMessageW      = user32.NewProc("GetMessageW")
	procTranslateMessage = user32.NewProc("TranslateMessage")
	procDispatchMessageW = user32.NewProc("DispatchMessageW")
	procPostQuitMessage  = user32.NewProc("PostQuitMessage")
	procLoadIconW        = user32.NewProc("LoadIconW")
	procLoadCursorW      = user32.NewProc("LoadCursorW")

	kernel32             = windows.NewLazySystemDLL("kernel32.dll")
	procOpenFileMappingW = kernel32.NewProc("OpenFileMappingW")
)

type wndClassEx struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   windows.Handle
	Icon       windows.Handle
	Cursor     windows.Handle
	Background windows.Handle
	MenuName   *uint16
	ClassName  *uint16
	IconSm     windows.Handle
}

type msg struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      struct{ X, Y int32 }
}

type copyDataStruct struct {
	Data uintptr
	Size uint32
	Ptr  uintptr
}

// Sizes on amd64 and arm64.
var (
	_ [80 - unsafe.Sizeof(wndClassEx{})]byte
	_ [unsafe.Sizeof(wndClassEx{}) - 80]byte
	_ [24 - unsafe.Sizeof(copyDataStruct{})]byte
	_ [unsafe.Sizeof(copyDataStruct{}) - 24]byte
)

var (
	// Callbacks are never freed: create the window procedure once.
	wndProcCallback = windows.NewCallback(wndProc)

	servedMu sync.Mutex
	served   agent.Agent
)

// IsRunning reports whether a Pageant window already exists.
func IsRunning() bool {
	name, _ := windows.UTF16PtrFromString(windowName)
	r, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(name)))
	return r != 0
}

// Run creates the Pageant window and serves a until the window is destroyed.
func Run(a agent.Agent) error {
	if IsRunning() {
		return ErrAlreadyRunning
	}
	servedMu.Lock()
	served = a
	servedMu.Unlock()

	// The window belongs to the thread that created it: messages are only
	// retrieved and dispatched there.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if err := createWindow(); err != nil {
		return err
	}
	var m msg
	for {
		r, _, err := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		switch int32(r) {
		case -1:
			return fmt.Errorf("GetMessageW: %w", err)
		case 0:
			slog.Debug("pageant: window closed")
			return nil
		}
		// Both return message results, not errors.
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func createWindow() error {
	var inst windows.Handle
	if err := windows.GetModuleHandleEx(0, nil, &inst); err != nil {
		return fmt.Errorf("GetModuleHandleEx: %w", err)
	}
	name, _ := windows.UTF16PtrFromString(windowName)
	icon, _, _ := procLoadIconW.Call(0, idiApplication)
	cursor, _, _ := procLoadCursorW.Call(0, idcArrow)
	wc := wndClassEx{
		WndProc:    wndProcCallback,
		Instance:   inst,
		Icon:       windows.Handle(icon),
		Cursor:     windows.Handle(cursor),
		Background: colorWindow + 1,
		ClassName:  name,
		IconSm:     windows.Handle(icon),
	}
	wc.Size = uint32(unsafe.Sizeof(wc))
	if r, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return fmt.Errorf("RegisterClassExW: %w", err)
	}
	// PuTTY finds the agent with FindWindow("Pageant", "Pageant"), which
	// does not see message-only windows: this must be a hidden top-level one.
	hwnd, _, err := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(name)),
		uintptr(unsafe.Pointer(name)),
		wsOverlappedWindow|wsVScroll,
		cwUseDefault, cwUseDefault, cwUseDefault, cwUseDefault,
		0, 0, uintptr(inst), 0)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowExW: %w", err)
	}
	// ShowWindow returns the previous visibility, not an error.
	_, _, _ = procShowWindow.Call(hwnd, swHide)
	return nil
}

func wndProc(hwnd, message, wParam, lParam uintptr) uintptr {
	switch message {
	case wmCopyData:
		cds := (*copyDataStruct)(ptr(lParam))
		if cds.Data == copyDataID {
			if err := handleCopyData(cds); err != nil {
				slog.Debug("pageant: request failed", "error", err)
			}
		}
		return 1
	case wmDestroy:
		_, _, _ = procPostQuitMessage.Call(0) // returns nothing
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, message, wParam, lParam)
	return r
}

func ptr(u uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&u))
}

func handleCopyData(cds *copyDataStruct) error {
	if cds.Ptr == 0 || cds.Size == 0 {
		return fmt.Errorf("empty mapping name")
	}
	// The name is NUL-terminated ANSI text.
	mapName := string(unsafe.Slice((*byte)(ptr(cds.Ptr)), cds.Size-1))
	slog.Debug("pageant: request", "mapping", mapName)

	name, err := windows.UTF16PtrFromString(mapName)
	if err != nil {
		return err
	}
	h, _, err := procOpenFileMappingW.Call(fileMapAllAccess, 0, uintptr(unsafe.Pointer(name)))
	if h == 0 {
		return fmt.Errorf("OpenFileMappingW: %w", err)
	}
	defer func() {
		if err := windows.CloseHandle(windows.Handle(h)); err != nil {
			slog.Debug("pageant: CloseHandle", "error", err)
		}
	}()

	addr, err := windows.MapViewOfFile(windows.Handle(h), windows.FILE_MAP_WRITE, 0, 0, 0)
	if err != nil {
		return fmt.Errorf("MapViewOfFile: %w", err)
	}
	defer func() {
		if err := windows.UnmapViewOfFile(addr); err != nil {
			slog.Debug("pageant: UnmapViewOfFile", "error", err)
		}
	}()

	n := binary.BigEndian.Uint32(unsafe.Slice((*byte)(ptr(addr)), 4))
	req := append([]byte(nil), unsafe.Slice((*byte)(ptr(addr)), int(n)+4)...)

	servedMu.Lock()
	a := served
	servedMu.Unlock()
	reply, err := serveOne(a, req)
	if err != nil {
		return err
	}
	copy(unsafe.Slice((*byte)(ptr(addr)), len(reply)), reply)
	return nil
}

//go:build windows

package pageant

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	windowName = "Pageant"

	// copyDataID tags the WM_COPYDATA messages sent by PuTTY's agent client.
	copyDataID = 0x804e50ba

	wmDestroy  = 0x0002
	wmClose    = 0x0010
	wmCopyData = 0x004A

	wsOverlappedWindow = 0x00CF0000
	wsVScroll          = 0x00200000
	cwUseDefault       = 0x80000000
	swHide             = 0
	colorWindow        = 5
	idiApplication     = 32512
	idcArrow           = 32512

	// READ_CONTROL is needed by GetSecurityInfo.
	mappingAccess = windows.FILE_MAP_READ | windows.FILE_MAP_WRITE | windows.READ_CONTROL

	// maxView caps what is read from a client's mapping; it matches the
	// request limit of mcagent.
	maxView = 16 << 20
)

var (
	user32               = windows.NewLazySystemDLL("user32.dll")
	procRegisterClassExW = user32.NewProc("RegisterClassExW")
	procUnregisterClassW = user32.NewProc("UnregisterClassW")
	procCreateWindowExW  = user32.NewProc("CreateWindowExW")
	procDestroyWindow    = user32.NewProc("DestroyWindow")
	procShowWindow       = user32.NewProc("ShowWindow")
	procFindWindowW      = user32.NewProc("FindWindowW")
	procDefWindowProcW   = user32.NewProc("DefWindowProcW")
	procGetMessageW      = user32.NewProc("GetMessageW")
	procTranslateMessage = user32.NewProc("TranslateMessage")
	procDispatchMessageW = user32.NewProc("DispatchMessageW")
	procPostMessageW     = user32.NewProc("PostMessageW")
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
	_ [48 - unsafe.Sizeof(msg{})]byte
	_ [unsafe.Sizeof(msg{}) - 48]byte
	_ [24 - unsafe.Sizeof(copyDataStruct{})]byte
	_ [unsafe.Sizeof(copyDataStruct{}) - 24]byte
)

// Callbacks are never freed: create the window procedure once.
var wndProcCallback = windows.NewCallback(wndProc)

// server is what the window procedure, which has no context argument,
// serves. One window per process.
type server struct {
	h    Handler
	warn io.Writer
	// owners are the SIDs a client mapping may belong to.
	owners []*windows.SID
}

var (
	currentMu sync.Mutex
	current   *server
)

func currentServer() *server {
	currentMu.Lock()
	defer currentMu.Unlock()
	return current
}

// Window is a running Pageant window.
type Window struct {
	hwnd uintptr
	done chan struct{}
	err  error
}

// IsRunning reports whether a Pageant window already exists.
func IsRunning() bool {
	name, _ := windows.UTF16PtrFromString(windowName)
	r, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(name)))
	return r != 0
}

// Start creates the Pageant window and serves h from it until Close. User
// messages, such as a reply too big for the client, go to warn.
func Start(h Handler, warn io.Writer) (*Window, error) {
	if IsRunning() {
		return nil, ErrAlreadyRunning
	}
	owners, err := allowedOwners()
	if err != nil {
		return nil, err
	}
	currentMu.Lock()
	if current != nil {
		currentMu.Unlock()
		return nil, ErrAlreadyRunning
	}
	current = &server{h: h, warn: warn, owners: owners}
	currentMu.Unlock()

	w := &Window{done: make(chan struct{})}
	ready := make(chan error, 1)
	go w.run(ready)
	if err := <-ready; err != nil {
		<-w.done
		return nil, err
	}
	return w, nil
}

// Wait returns when the window is closed, by Close or by a WM_CLOSE from
// another process.
func (w *Window) Wait() error {
	<-w.done
	return w.err
}

// Close destroys the window and waits for its message loop to end. A
// request being served is finished first.
func (w *Window) Close() error {
	select {
	case <-w.done:
		return w.err
	default:
	}
	// Only the owner thread may call DestroyWindow.
	if r, _, err := procPostMessageW.Call(w.hwnd, wmClose, 0, 0); r == 0 {
		select {
		case <-w.done:
			return w.err
		default:
			return fmt.Errorf("PostMessageW: %w", err)
		}
	}
	return w.Wait()
}

func (w *Window) run(ready chan<- error) {
	defer close(w.done)
	defer func() {
		currentMu.Lock()
		current = nil
		currentMu.Unlock()
	}()

	// The window belongs to the thread that created it: messages are only
	// retrieved and dispatched there.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hwnd, unregister, err := createWindow()
	if err != nil {
		w.err = err
		ready <- err
		return
	}
	defer unregister()
	w.hwnd = hwnd
	ready <- nil

	var m msg
	for {
		r, _, err := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		switch int32(r) {
		case -1:
			_, _, _ = procDestroyWindow.Call(hwnd)
			w.err = fmt.Errorf("GetMessageW: %w", err)
			return
		case 0:
			slog.Debug("pageant: window closed")
			return
		}
		// Both return message results, not errors.
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func createWindow() (uintptr, func(), error) {
	var inst windows.Handle
	if err := windows.GetModuleHandleEx(0, nil, &inst); err != nil {
		return 0, nil, fmt.Errorf("GetModuleHandleEx: %w", err)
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
	if r, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 &&
		!errors.Is(err, windows.ERROR_CLASS_ALREADY_EXISTS) {
		return 0, nil, fmt.Errorf("RegisterClassExW: %w", err)
	}
	unregister := func() {
		_, _, _ = procUnregisterClassW.Call(uintptr(unsafe.Pointer(name)), uintptr(inst))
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
		unregister()
		return 0, nil, fmt.Errorf("CreateWindowExW: %w", err)
	}
	// ShowWindow returns the previous visibility, not an error.
	_, _, _ = procShowWindow.Call(hwnd, swHide)
	return hwnd, unregister, nil
}

// wndProc returns non-zero to WM_COPYDATA only when a reply was written:
// PuTTY reads the mapping back only in that case.
func wndProc(hwnd, message, wParam, lParam uintptr) uintptr {
	switch message {
	case wmCopyData:
		s := currentServer()
		if s == nil || lParam == 0 {
			return 0
		}
		cds := (*copyDataStruct)(ptr(lParam))
		if cds.Data != copyDataID {
			return 0
		}
		ok, err := s.handle(cds)
		if err != nil {
			slog.Debug("pageant: request failed", "error", err)
		}
		if ok {
			return 1
		}
		return 0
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

// handle serves the request of one WM_COPYDATA. cds is only valid during the
// message: the mapping name is copied before use.
func (s *server) handle(cds *copyDataStruct) (bool, error) {
	if cds.Ptr == 0 || cds.Size == 0 || cds.Size > maxMapNameLen {
		return false, fmt.Errorf("bad mapping name size %d", cds.Size)
	}
	raw := append([]byte(nil), unsafe.Slice((*byte)(ptr(cds.Ptr)), cds.Size)...)
	mapName, err := mappingName(raw)
	if err != nil {
		return false, err
	}
	name, err := windows.UTF16PtrFromString(mapName)
	if err != nil {
		return false, err
	}
	r, _, err := procOpenFileMappingW.Call(mappingAccess, 0, uintptr(unsafe.Pointer(name)))
	if r == 0 {
		return false, fmt.Errorf("OpenFileMappingW %q: %w", mapName, err)
	}
	h := windows.Handle(r)
	defer func() {
		if err := windows.CloseHandle(h); err != nil {
			slog.Debug("pageant: CloseHandle", "error", err)
		}
	}()

	// Another user's process could create a mapping with the expected name:
	// like PuTTY, only serve mappings this user owns.
	if err := s.checkOwner(h); err != nil {
		return false, err
	}

	addr, err := windows.MapViewOfFile(h, windows.FILE_MAP_WRITE, 0, 0, 0)
	if err != nil {
		return false, fmt.Errorf("MapViewOfFile: %w", err)
	}
	defer func() {
		if err := windows.UnmapViewOfFile(addr); err != nil {
			slog.Debug("pageant: UnmapViewOfFile", "error", err)
		}
	}()

	// The client chooses the mapping size: 8 KiB for old PuTTY, 256 KiB
	// for recent ones.
	var mbi windows.MemoryBasicInformation
	if err := windows.VirtualQuery(addr, &mbi, unsafe.Sizeof(mbi)); err != nil {
		return false, fmt.Errorf("VirtualQuery: %w", err)
	}
	size := min(mbi.RegionSize, maxView)
	view := unsafe.Slice((*byte)(ptr(addr)), size)
	return handleView(s.h, view, s.warn)
}

func (s *server) checkOwner(h windows.Handle) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("GetSecurityInfo: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("mapping owner: %w", err)
	}
	if owner == nil {
		return errors.New("mapping has no owner")
	}
	for _, o := range s.owners {
		if owner.Equals(o) {
			return nil
		}
	}
	return fmt.Errorf("mapping owned by %s, not by this user", owner)
}

// allowedOwners returns the user SID and the default owner of objects this
// process creates: an elevated process creates them owned by the
// Administrators group. PuTTY's Pageant accepts the same two.
func allowedOwners() ([]*windows.SID, error) {
	t := windows.GetCurrentProcessToken() // pseudo-handle: not closed
	tu, err := t.GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("GetTokenUser: %w", err)
	}
	user, err := tu.User.Sid.Copy()
	if err != nil {
		return nil, err
	}
	def, err := tokenOwner(t)
	if err != nil {
		return nil, err
	}
	return []*windows.SID{user, def}, nil
}

func tokenOwner(t windows.Token) (*windows.SID, error) {
	n := uint32(64)
	for {
		buf := make([]byte, n)
		err := windows.GetTokenInformation(t, windows.TokenOwner, &buf[0], n, &n)
		if err == nil {
			// TOKEN_OWNER holds a pointer into buf itself.
			sid := (*struct{ Owner *windows.SID })(unsafe.Pointer(&buf[0])).Owner
			return sid.Copy()
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
			return nil, fmt.Errorf("GetTokenInformation(TokenOwner): %w", err)
		}
	}
}

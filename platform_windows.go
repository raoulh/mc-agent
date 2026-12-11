//go:build windows

package main

import (
	"errors"
	"fmt"
	"log"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	cli "github.com/jawher/mow.cli"
	"golang.org/x/sys/windows"

	"github.com/raoulh/mc-agent/internal/mcagent"
	"github.com/raoulh/mc-agent/internal/pageant"
	"github.com/raoulh/mc-agent/internal/winpipe"
)

const longHelpText = `SSH agent that uses moolticute to store/load your keys. It serves PuTTY
clients as Pageant and Windows OpenSSH clients (ssh.exe, ssh-add.exe, Git) on
the named pipe \\.\pipe\openssh-ssh-agent.

The Windows ssh-agent service uses the same pipe. To let mc-agent serve it,
run once in an administrator PowerShell:
  Stop-Service ssh-agent; Set-Service ssh-agent -StartupType Disabled

An easy way to setup is to enable the "Autostart SSH Agent" setting in the Moolticute app.

For more information: https://github.com/raoulh/mc-agent/blob/master/docs/mc-agent.md`

var (
	noPipe   *bool
	pipeName *string

	// attachedConsole is set when the output goes to the console of the
	// parent shell, which init attached.
	attachedConsole bool

	kernel32        = windows.NewLazySystemDLL("kernel32.dll")
	procAttachConsl = kernel32.NewProc("AttachConsole")
	procFreeConsole = kernel32.NewProc("FreeConsole")
)

// The release build is a GUI program so that Moolticute starts it without a
// console window; commands run from cmd or PowerShell still need to print.
func init() {
	attachedConsole = attachParentConsole()
}

func setupPlatformOpts(app *cli.Cli) {
	app.Spec += "[--no-pipe][--pipe-name]"

	noPipe = app.BoolOpt("no-pipe", false, "Do not serve Windows OpenSSH clients on a named pipe")
	pipeName = app.StringOpt("pipe-name", winpipe.DefaultName, "Named pipe for Windows OpenSSH clients (SSH_AUTH_SOCK)")
}

func runAgent(a *mcagent.Agent) error {
	name := ""
	if !*noPipe {
		var err error
		if name, err = winpipe.NormalizeName(*pipeName); err != nil {
			return err
		}
	}

	stop := make(chan struct{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case s := <-sig:
			slog.Debug("stopping", "signal", s)
			close(stop)
		case <-done:
		}
	}()

	err := winpipe.Run(winpipe.Config{
		PipeName: name,
		Listen:   winpipe.Listen,
		StartPageant: func() (winpipe.Window, error) {
			w, err := pageant.Start(a, os.Stderr)
			if err != nil {
				return nil, err
			}
			return w, nil
		},
		Agent:   a,
		Warn:    os.Stderr,
		Stop:    stop,
		Started: detachConsole,
	})
	if errors.Is(err, pageant.ErrAlreadyRunning) {
		fmt.Fprintln(os.Stderr, "mc-agent: a Pageant is already running, not starting a second agent")
		return nil
	}
	return err
}

// detachConsole leaves the parent's console once the startup messages are
// printed: attached, the agent would die with Ctrl+C or the closing of that
// console. --debug keeps it to show the logs.
func detachConsole() {
	if !attachedConsole || *debugOpt {
		return
	}
	if r, _, err := procFreeConsole.Call(); r == 0 {
		slog.Debug("FreeConsole", "error", err)
	}
}

// attachParentConsole points the standard outputs that have no valid handle
// to the console of the parent process, if any. Valid handles are
// redirections, such as the pipe Moolticute reads: they are never replaced.
func attachParentConsole() bool {
	outOK := validStdHandle(windows.STD_OUTPUT_HANDLE)
	errOK := validStdHandle(windows.STD_ERROR_HANDLE)
	if outOK && errOK {
		return false
	}
	const attachParentProcess = ^uintptr(0) // (DWORD)-1
	if r, _, _ := procAttachConsl.Call(attachParentProcess); r == 0 {
		return false
	}
	// os.Stdout and os.Stderr keep the handles read at startup: reopen the
	// console even if AttachConsole filled the standard handles.
	if !outOK {
		if f := openConsoleOutput(windows.STD_OUTPUT_HANDLE); f != nil {
			os.Stdout = f
		}
	}
	if !errOK {
		if f := openConsoleOutput(windows.STD_ERROR_HANDLE); f != nil {
			os.Stderr = f
			log.SetOutput(os.Stderr)
		}
	}
	return true
}

func validStdHandle(std uint32) bool {
	h, err := windows.GetStdHandle(std)
	if err != nil || h == 0 || h == windows.InvalidHandle {
		return false
	}
	_, err = windows.GetFileType(h)
	return err == nil
}

func openConsoleOutput(std uint32) *os.File {
	name, _ := windows.UTF16PtrFromString("CONOUT$")
	h, err := windows.CreateFile(name,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil
	}
	if err := windows.SetStdHandle(std, h); err != nil {
		_ = windows.CloseHandle(h)
		return nil
	}
	return os.NewFile(uintptr(h), "CONOUT$")
}

//go:build !windows

package main

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	cli "github.com/jawher/mow.cli"

	"github.com/raoulh/mc-agent/internal/mcagent"
)

const longHelpText = `SSH agent that uses moolticute to store/load your keys

Like ssh-agent, mc-agent starts in the background and prints the commands that set
SSH_AUTH_SOCK and SSH_AGENT_PID. Evaluate them from your shell startup file:

  eval "$(mc-agent --address "$XDG_RUNTIME_DIR/mc-agent.sock")" >/dev/null

If an agent already listens on the address, it is reused. Use -c for csh syntax, -s for sh
syntax (the default follows $SHELL), and -k to stop the agent designated by SSH_AGENT_PID.
With --no-fork the agent stays in the foreground (for systemd or launchd) and prints the same
commands once it listens.

For more information: https://github.com/raoulh/mc-agent/blob/master/docs/mc-agent.md`

const (
	// Not os.TempDir: a macOS $TMPDIR makes the socket path longer than sun_path.
	tmpRoot   = "/tmp"
	tmpPrefix = "moolticute-ssh-agent"
	// ownedDirEnv hands the auto-created directory to the forked daemon,
	// which removes it on exit.
	ownedDirEnv = "MC_AGENT_TMPDIR"
	agentName   = "mc-agent"
)

var (
	sockPath *string
	noFork   *bool
	shOpt    *bool
	cshOpt   *bool
	killOpt  *bool
	logFile  *string

	out io.Writer = os.Stdout

	readyTimeout = 10 * time.Second
	probeTimeout = 2 * time.Second
	lockTimeout  = 5 * time.Second

	// processName is replaced by the tests.
	processName = commandName
)

func setupPlatformOpts(app *cli.Cli) {
	app.Spec += "[-a][-n][-s | -c][-k][--log-file]"

	sockPath = app.StringOpt("a address", "", "Bind to this socket address")
	noFork = app.BoolOpt("n no-fork", false, "Do not fork in background, use this with systemd")
	shOpt = app.BoolOpt("s sh", false, "Print Bourne shell commands (the default unless $SHELL is a csh)")
	cshOpt = app.BoolOpt("c csh", false, "Print C shell commands")
	killOpt = app.BoolOpt("k kill", false, "Kill the agent designated by SSH_AGENT_PID and print the commands that unset the variables")
	logFile = app.StringOpt("log-file", "", "Append the warnings of the background agent to this file")
}

func runAgent(a *mcagent.Agent) error {
	if *killOpt {
		return killAgent(out, os.Getenv("SSH_AGENT_PID"), useCsh())
	}
	if err := checkSocketPath(*sockPath); err != nil {
		return err
	}
	if *noFork {
		return serve(a, *sockPath)
	}
	return startBackground(*sockPath)
}

func useCsh() bool {
	if *cshOpt {
		return true
	}
	if *shOpt {
		return false
	}
	return strings.HasSuffix(os.Getenv("SHELL"), "csh")
}

// checkSocketPath refuses what writeEnv cannot put inside single quotes: a
// quote, a newline, or "!", which csh expands even there.
func checkSocketPath(path string) error {
	for _, r := range path {
		if r == '\'' || r == '!' || unicode.IsControl(r) {
			return fmt.Errorf("%w: the socket path %q contains %q, which cannot be quoted for the shell", errUsage, path, r)
		}
	}
	return nil
}

var shellSafe = regexp.MustCompile(`^[A-Za-z0-9_./:@%+=,-]+$`)

// shellQuote leaves usual paths bare, like ssh-agent prints them.
func shellQuote(s string) string {
	if shellSafe.MatchString(s) {
		return s
	}
	return "'" + s + "'"
}

func writeEnv(w io.Writer, csh bool, path string, pid int) {
	set := func(name, value string) {
		if csh {
			_, _ = fmt.Fprintf(w, "setenv %s %s;\n", name, value)
		} else {
			_, _ = fmt.Fprintf(w, "%s=%s; export %s;\n", name, value, name)
		}
	}
	set("SSH_AUTH_SOCK", shellQuote(path))
	if pid > 0 {
		set("SSH_AGENT_PID", strconv.Itoa(pid))
		_, _ = fmt.Fprintf(w, "echo Agent pid %d;\n", pid)
	}
}

func killAgent(w io.Writer, pidText string, csh bool) error {
	if pidText == "" {
		return errors.New("SSH_AGENT_PID is not set, cannot kill the agent")
	}
	pid, err := strconv.Atoi(pidText)
	if err != nil || pid <= 1 {
		return fmt.Errorf("invalid SSH_AGENT_PID %q", pidText)
	}
	// A stale SSH_AGENT_PID may name a reused pid: never signal another program.
	verify := func() error {
		name, err := processName(pid)
		if err != nil {
			return fmt.Errorf("cannot identify process %d: %w", pid, err)
		}
		if name != agentName && name != selfName() {
			return fmt.Errorf("process %d is %q, not %s", pid, name, agentName)
		}
		return nil
	}
	if err := terminate(pid, verify); err != nil {
		return err
	}
	for _, v := range []string{"SSH_AUTH_SOCK", "SSH_AGENT_PID"} {
		if csh {
			_, _ = fmt.Fprintf(w, "unsetenv %s;\n", v)
		} else {
			_, _ = fmt.Fprintf(w, "unset %s;\n", v)
		}
	}
	_, _ = fmt.Fprintf(w, "echo Agent pid %d killed;\n", pid)
	return nil
}

func terminateByPid(pid int, verify func() error) error {
	if err := verify(); err != nil {
		return err
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		return fmt.Errorf("cannot kill process %d: %w", pid, err)
	}
	return nil
}

func selfName() string {
	exe, err := os.Executable()
	if err != nil {
		return agentName
	}
	return filepath.Base(exe)
}

// ps is the only way to get a process name that works on both Linux and macOS.
func commandName(pid int) (string, error) {
	//nolint:gosec // G204: pid is an integer
	b, err := exec.Command("ps", "-o", "comm=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return "", err
	}
	return filepath.Base(strings.TrimSpace(string(b))), nil
}

type sockState int

const (
	sockAbsent sockState = iota
	sockStale
	sockLive
)

// agentProbe is an extension request ("query"): the agent answers without
// reading the device, unlike a request for identities, which would ask the
// user to unlock it at every shell start.
var agentProbe = append([]byte{0, 0, 0, 10, 27, 0, 0, 0, 5}, "query"...)

type peer struct{ uid, pid int }

var errNoPeerCred = errors.New("peer credentials are not available on this system")

// checkSocketFile accepts only a socket of ours: anything else may be a trap
// set in a shared directory. The mode is not checked, since nobody else can
// create a file in our name, and older versions left sockets wider than 0600.
func checkSocketFile(path string, mode os.FileMode, owner, self int) error {
	switch {
	case mode&os.ModeSymlink != 0:
		return fmt.Errorf("%s is a symbolic link, not a socket", path)
	case mode.Type() != os.ModeSocket:
		return fmt.Errorf("%s exists and is not a socket", path)
	case owner != self:
		return fmt.Errorf("%s belongs to another user (uid %d)", path, owner)
	}
	return nil
}

// openSocketWarning flags a reused agent whose socket other users can
// connect to, as older versions created it with the umask.
func openSocketWarning(path string, mode os.FileMode) string {
	if mode.Perm()&0o022 == 0 {
		return ""
	}
	return fmt.Sprintf("mc-agent: the running agent lets other users connect to %s (mode %#o); restart it with this version (mc-agent -k, or stop its service)", path, mode.Perm())
}

func warnOpenSocket(path string) {
	if fi, err := os.Lstat(path); err == nil {
		if w := openSocketWarning(path, fi.Mode()); w != "" {
			fmt.Fprintln(os.Stderr, w)
		}
	}
}

func checkSocketPeer(path string, uid, self int) error {
	if uid != self {
		return fmt.Errorf("%s is served by a process of another user (uid %d)", path, uid)
	}
	return nil
}

func fileOwner(fi os.FileInfo) int {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid)
	}
	return -1
}

// inspectSocket tells whether path is free, left by a dead agent, or served by
// an agent, whose pid is returned when the system can tell. A socket that is
// not ours is an error, never stale: it must not be reused nor removed.
func inspectSocket(path string) (sockState, int, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return sockAbsent, 0, nil
	}
	if err != nil {
		return 0, 0, err
	}
	if err := checkSocketFile(path, fi.Mode(), fileOwner(fi), os.Getuid()); err != nil {
		return 0, 0, err
	}
	c, err := net.DialTimeout("unix", path, probeTimeout)
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return sockStale, 0, nil
	case errors.Is(err, os.ErrNotExist):
		return sockAbsent, 0, nil
	case err != nil:
		return 0, 0, err
	}
	defer c.Close()
	pid := 0
	if uc, ok := c.(*net.UnixConn); ok {
		p, err := peerCred(uc)
		switch {
		case errors.Is(err, errNoPeerCred):
		case err != nil:
			return 0, 0, fmt.Errorf("cannot identify the process serving %s: %w", path, err)
		default:
			if err := checkSocketPeer(path, p.uid, os.Getuid()); err != nil {
				return 0, 0, err
			}
			pid = p.pid
		}
	}
	notAgent := fmt.Errorf("%s is served by a program that is not an SSH agent", path)
	_ = c.SetDeadline(time.Now().Add(probeTimeout))
	if _, err := c.Write(agentProbe); err != nil {
		return 0, 0, notAgent
	}
	var reply [5]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil {
		return 0, 0, notAgent
	}
	// SSH_AGENT_FAILURE, SSH_AGENT_SUCCESS or SSH_AGENT_EXTENSION_FAILURE.
	if reply[4] != 5 && reply[4] != 6 && reply[4] != 28 {
		return 0, 0, notAgent
	}
	return sockLive, pid, nil
}

type alreadyRunningError struct{ pid int }

func (e *alreadyRunningError) Error() string { return "an agent is already serving this socket" }

// listenUnix binds path with mode 0600. A socket left by a dead agent is
// replaced; one served by a live agent gives *alreadyRunningError. The lock
// on the directory serializes agents started at the same moment.
func listenUnix(path string) (net.Listener, error) {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	if err := lockDir(dir, lockTimeout); err != nil {
		return nil, err
	}
	defer func() { _ = syscall.Flock(int(dir.Fd()), syscall.LOCK_UN) }()

	state, pid, err := inspectSocket(path)
	if err != nil {
		return nil, err
	}
	switch state {
	case sockLive:
		return nil, &alreadyRunningError{pid: pid}
	case sockStale:
		slog.Debug("removing a socket left by a dead agent", "socket", path)
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	case sockAbsent:
	}

	// The umask closes the window between bind and chmod; the chmod covers
	// systems where bind ignores the umask.
	old := syscall.Umask(0o177)
	l, err := net.Listen("unix", path)
	syscall.Umask(old)
	if err != nil {
		return nil, fmt.Errorf("listen error: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = l.Close()
		return nil, err
	}
	return l, nil
}

// lockDir does not wait forever: in a shared directory another user can hold
// the lock.
func lockDir(dir *os.File, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return fmt.Errorf("cannot lock %s: %w", dir.Name(), err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("cannot lock %s: another process has held the lock for %s", dir.Name(), timeout)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// isOwnedTempDir limits what the daemon may RemoveAll when the directory comes
// from the environment.
func isOwnedTempDir(dir string) bool {
	return dir != "" && filepath.Dir(dir) == tmpRoot && strings.HasPrefix(filepath.Base(dir), tmpPrefix)
}

// openLog refuses a link or a file of another user planted at path, and
// closes a file that other users could read. O_NONBLOCK keeps a FIFO from
// blocking the open; it changes nothing for a regular file.
func openLog(path string) (*os.File, error) {
	//nolint:gosec // G304: the user names the log file
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if errors.Is(err, syscall.ELOOP) {
		return nil, fmt.Errorf("log file %s is a symbolic link", path)
	}
	if err != nil {
		return nil, err
	}
	if err := checkLog(f); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func checkLog(f *os.File) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("log file %s is not a regular file", f.Name())
	}
	if owner := fileOwner(fi); owner != os.Getuid() {
		return fmt.Errorf("log file %s belongs to another user (uid %d)", f.Name(), owner)
	}
	if fi.Mode().Perm()&^0o600 != 0 {
		return f.Chmod(0o600)
	}
	return nil
}

// startBackground starts the daemon, waits until it answers, then prints the
// environment for the shell to evaluate.
func startBackground(path string) error {
	ownedDir := ""
	if path == "" {
		dir, err := os.MkdirTemp(tmpRoot, tmpPrefix)
		if err != nil {
			return err
		}
		ownedDir = dir
		path = filepath.Join(dir, "agent.sock")
	} else {
		state, pid, err := inspectSocket(path)
		if err != nil {
			return err
		}
		if state == sockLive {
			warnOpenSocket(path)
			writeEnv(out, useCsh(), path, pid)
			return nil
		}
	}
	cleanup := func() {
		if ownedDir != "" {
			_ = os.RemoveAll(ownedDir)
		}
	}

	exe, err := os.Executable()
	if err != nil {
		exe = os.Args[0]
	}
	args := append(append([]string{}, os.Args[1:]...), "--no-fork")
	if ownedDir != "" {
		args = append(args, "--address="+path)
	}
	//nolint:gosec // G204: re-executes this binary with its own arguments
	cmd := exec.Command(exe, args...)
	// Stdin and stdout stay on /dev/null, even with --debug: a daemon holding
	// the pipe of $(...) would block the shell forever.
	switch {
	case *logFile != "":
		f, err := openLog(*logFile)
		if err != nil {
			cleanup()
			return err
		}
		defer f.Close()
		cmd.Stderr = f
	case *debugOpt:
		cmd.Stderr = os.Stderr
	}
	cmd.Env = os.Environ()
	if ownedDir != "" {
		cmd.Env = append(cmd.Env, ownedDirEnv+"="+ownedDir)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		cleanup()
		return fmt.Errorf("cannot start the agent in background: %w", err)
	}

	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	pid, err := waitReady(path, cmd.Process, exited)
	if err != nil {
		cleanup()
		return err
	}
	if pid == 0 {
		pid = cmd.Process.Pid
	}
	writeEnv(out, useCsh(), path, pid)
	return nil
}

func waitReady(path string, proc *os.Process, exited <-chan error) (int, error) {
	deadline := time.After(readyTimeout)
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case err := <-exited:
			// The daemon exits 0 when another one won the race for the socket.
			if state, pid, _ := inspectSocket(path); err == nil && state == sockLive {
				return pid, nil
			}
			if err == nil {
				err = errors.New("exited without serving")
			}
			return 0, fmt.Errorf("the agent died at startup: %w (see --debug or --log-file)", err)
		case <-deadline:
			_ = proc.Kill()
			return 0, fmt.Errorf("the agent did not answer on %s within %s", path, readyTimeout)
		case <-tick.C:
			if state, pid, err := inspectSocket(path); err == nil && state == sockLive {
				return pid, nil
			}
		}
	}
}

// daemonLogger replaces the logger of main, which drops everything without
// --debug: a daemon must keep its warnings.
func daemonLogger() (func(), error) {
	level := slog.LevelWarn
	if *debugOpt {
		level = slog.LevelDebug
	}
	var w io.Writer = os.Stderr
	closeLog := func() {}
	if *logFile != "" {
		f, err := openLog(*logFile)
		if err != nil {
			return nil, err
		}
		w = f
		closeLog = func() { _ = f.Close() }
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: level})))
	return closeLog, nil
}

// serve runs the daemon until SIGINT, SIGTERM or SIGHUP, then removes its
// socket and the directory it owns.
func serve(a *mcagent.Agent, path string) error {
	closeLog, err := daemonLogger()
	if err != nil {
		return err
	}
	defer closeLog()

	ownedDir := os.Getenv(ownedDirEnv)
	if !isOwnedTempDir(ownedDir) {
		ownedDir = ""
	}
	if path == "" {
		dir, err := os.MkdirTemp(tmpRoot, tmpPrefix)
		if err != nil {
			return err
		}
		ownedDir = dir
		path = filepath.Join(dir, "agent.sock")
	}
	defer func() {
		if ownedDir != "" && filepath.Dir(path) == ownedDir {
			_ = os.RemoveAll(ownedDir) //nolint:gosec // G703: checked by isOwnedTempDir or created above
		}
	}()

	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigc)

	l, err := listenUnix(path)
	var running *alreadyRunningError
	if errors.As(err, &running) {
		slog.Info("an agent already serves this socket, exiting", "socket", path)
		ownedDir = ""
		warnOpenSocket(path)
		writeEnv(out, useCsh(), path, running.pid)
		return nil
	}
	if err != nil {
		return err
	}
	defer os.Remove(path)
	l = uidListener{Listener: l, self: os.Getuid()}

	go func() {
		sig := <-sigc
		slog.Debug("shutting down", "signal", sig.String())
		_ = l.Close()
	}()

	slog.Debug("starting Moolticute SSH agent", "socket", path)
	// The detached child of the fork mode has stdout on /dev/null.
	writeEnv(out, useCsh(), path, os.Getpid())

	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("accept error: %w", err)
		}
		go func() {
			defer c.Close()
			if err := a.Serve(c); !errors.Is(err, io.EOF) {
				slog.Debug("agent connection closed", "error", err)
			}
		}()
	}
}

// uidListener drops clients of another user, as ssh-agent does, in case the
// mode of the socket or of its directory lets them connect.
type uidListener struct {
	net.Listener
	self int
}

func (l uidListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if err := checkClient(c, l.self); err != nil {
			slog.Warn("refusing a client", "error", err)
			_ = c.Close()
			continue
		}
		return c, nil
	}
}

func checkClient(c net.Conn, self int) error {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return nil
	}
	p, err := peerCred(uc)
	if errors.Is(err, errNoPeerCred) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("cannot read the client credentials: %w", err)
	}
	if !clientAllowed(p.uid, self) {
		return fmt.Errorf("client uid %d is neither %d nor root", p.uid, self)
	}
	return nil
}

func clientAllowed(uid, self int) bool { return uid == self || uid == 0 }

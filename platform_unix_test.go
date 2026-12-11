//go:build !windows

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/sys/unix"

	"github.com/raoulh/mc-agent/internal/moolticute/mctest"
)

// shortDir returns a directory whose paths fit in sun_path, which t.TempDir
// often does not.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "mc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func serveKeyring(t *testing.T, l net.Listener) {
	t.Helper()
	kr := agent.NewKeyring()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = agent.ServeAgent(kr, c)
			}()
		}
	}()
}

// listenPrivate binds path with the mode an agent gives its socket.
func listenPrivate(t *testing.T, path string) net.Listener {
	t.Helper()
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	return l
}

func listenAgent(t *testing.T, path string) net.Listener {
	t.Helper()
	l := listenPrivate(t, path)
	serveKeyring(t, l)
	return l
}

// staleSocket leaves a socket file behind with nobody listening.
func staleSocket(t *testing.T, path string) {
	t.Helper()
	l := listenPrivate(t, path)
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = l.Close()
}

// fakeAgent answers SSH_AGENT_SUCCESS to everything, like a trap set by
// another user would.
func fakeAgent(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	l := listenPrivate(t, path)
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			// Closing before the probe is read can fail the client's write.
			_, _ = io.ReadFull(c, make([]byte, len(agentProbe)))
			_, _ = c.Write([]byte{0, 0, 0, 1, 6})
			_ = c.Close()
		}
	}()
}

func TestInspectSocket(t *testing.T) {
	dir := shortDir(t)

	t.Run("absent", func(t *testing.T) {
		st, _, err := inspectSocket(filepath.Join(dir, "none"))
		if err != nil || st != sockAbsent {
			t.Errorf("state %v, err %v", st, err)
		}
	})
	t.Run("regular file", func(t *testing.T) {
		p := filepath.Join(dir, "file")
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := inspectSocket(p); err == nil || !strings.Contains(err.Error(), "not a socket") {
			t.Errorf("err %v", err)
		}
	})
	t.Run("stale", func(t *testing.T) {
		p := filepath.Join(dir, "stale")
		staleSocket(t, p)
		st, _, err := inspectSocket(p)
		if err != nil || st != sockStale {
			t.Errorf("state %v, err %v", st, err)
		}
	})
	t.Run("live agent", func(t *testing.T) {
		p := filepath.Join(dir, "live")
		listenAgent(t, p)
		st, pid, err := inspectSocket(p)
		if err != nil || st != sockLive {
			t.Fatalf("state %v, err %v", st, err)
		}
		if pid != os.Getpid() {
			t.Logf("peer pid %d, want %d (unknown on this system?)", pid, os.Getpid())
		}
	})
	t.Run("not an agent", func(t *testing.T) {
		p := filepath.Join(dir, "other")
		l := listenPrivate(t, p)
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				_, _ = c.Write([]byte("HTTP/1.0 400 Bad Request\r\n\r\n"))
				_ = c.Close()
			}
		}()
		if _, _, err := inspectSocket(p); err == nil || !strings.Contains(err.Error(), "not an SSH agent") {
			t.Errorf("err %v", err)
		}
		if _, err := os.Stat(p); err != nil {
			t.Errorf("socket of another program removed: %v", err)
		}
	})
	t.Run("symbolic link to a live agent", func(t *testing.T) {
		target := filepath.Join(dir, "target")
		listenAgent(t, target)
		p := filepath.Join(dir, "link")
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		if _, _, err := inspectSocket(p); err == nil || !strings.Contains(err.Error(), "symbolic link") {
			t.Errorf("err %v", err)
		}
	})
	// Older versions created their socket with the umask: ours all the same.
	t.Run("our agent on a socket open to others", func(t *testing.T) {
		p := filepath.Join(dir, "open")
		fakeAgent(t, p, 0o666)
		if state, _, err := inspectSocket(p); err != nil || state != sockLive {
			t.Errorf("state %v, err %v", state, err)
		}
	})
	t.Run("our stale socket open to others", func(t *testing.T) {
		p := filepath.Join(dir, "openstale")
		staleSocket(t, p)
		//nolint:gosec // G302: the wide mode is the case under test
		if err := os.Chmod(p, 0o660); err != nil {
			t.Fatal(err)
		}
		if state, _, err := inspectSocket(p); err != nil || state != sockStale {
			t.Errorf("state %v, err %v", state, err)
		}
	})
}

func TestOpenSocketWarning(t *testing.T) {
	for _, c := range []struct {
		mode os.FileMode
		warn bool
	}{
		{0o600, false},
		{0o700, false},
		{0o644, false},
		// Connecting needs write permission: 0755 keeps others out.
		{0o755, false},
		{0o775, true},
		{0o620, true},
		{0o602, true},
		{0o666, true},
	} {
		w := openSocketWarning("/s", os.ModeSocket|c.mode)
		if (w != "") != c.warn {
			t.Errorf("%#o: %q", c.mode, w)
		}
		if c.warn && !strings.Contains(w, fmt.Sprintf("mode %#o", c.mode)) {
			t.Errorf("%#o: %q", c.mode, w)
		}
	}
}

func TestCheckSocketFile(t *testing.T) {
	const me, other = 1000, 1001
	for _, c := range []struct {
		name  string
		mode  os.FileMode
		owner int
		want  string
	}{
		{"ours", os.ModeSocket | 0o600, me, ""},
		{"owner only, no write", os.ModeSocket | 0o400, me, ""},
		{"regular file", 0o600, me, "not a socket"},
		{"directory", os.ModeDir | 0o700, me, "not a socket"},
		{"symbolic link", os.ModeSymlink | 0o777, me, "symbolic link"},
		{"another user", os.ModeSocket | 0o600, other, "another user (uid 1001)"},
		{"root", os.ModeSocket | 0o600, 0, "another user (uid 0)"},
		{"ours, open to the group", os.ModeSocket | 0o660, me, ""},
		{"ours, open to all", os.ModeSocket | 0o777, me, ""},
		{"another user, private", os.ModeSocket | 0o600, other, "another user"},
		{"another user, open to all", os.ModeSocket | 0o777, other, "another user"},
	} {
		err := checkSocketFile("/s", c.mode, c.owner, me)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	if err := checkSocketPeer("/s", me, me); err != nil {
		t.Errorf("own agent refused: %v", err)
	}
	for _, uid := range []int{other, 0} {
		if err := checkSocketPeer("/s", uid, me); err == nil || !strings.Contains(err.Error(), "another user") {
			t.Errorf("peer uid %d: %v", uid, err)
		}
	}
}

func TestClientAllowed(t *testing.T) {
	for _, c := range []struct {
		uid, self int
		want      bool
	}{
		{1000, 1000, true},
		{0, 1000, true},
		{1001, 1000, false},
		{1000, 0, false},
		{0, 0, true},
	} {
		if got := clientAllowed(c.uid, c.self); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

func TestUIDListener(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root is always allowed")
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("no peer credentials on " + runtime.GOOS)
	}
	dir := shortDir(t)
	accept := func(t *testing.T, self int) (net.Conn, <-chan net.Conn) {
		t.Helper()
		p := filepath.Join(dir, strconv.Itoa(self))
		l := uidListener{Listener: listenPrivate(t, p), self: self}
		got := make(chan net.Conn, 1)
		go func() {
			if c, err := l.Accept(); err == nil {
				got <- c
			}
		}()
		c, err := net.Dial("unix", p)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c, got
	}

	t.Run("same uid", func(t *testing.T) {
		_, got := accept(t, os.Getuid())
		select {
		case c := <-got:
			_ = c.Close()
		case <-time.After(5 * time.Second):
			t.Fatal("client refused")
		}
	})
	t.Run("another uid", func(t *testing.T) {
		c, got := accept(t, os.Getuid()+1)
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Errorf("read: %v, want EOF from a closed connection", err)
		}
		select {
		case <-got:
			t.Error("client of another uid accepted")
		default:
		}
	})
}

func TestListenUnix(t *testing.T) {
	dir := shortDir(t)

	t.Run("fresh socket is 0600", func(t *testing.T) {
		p := filepath.Join(dir, "fresh")
		l, err := listenUnix(p)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", fi.Mode().Perm())
		}
	})
	t.Run("umask is restored", func(t *testing.T) {
		old := syscall.Umask(0o022)
		defer syscall.Umask(old)
		l, err := listenUnix(filepath.Join(dir, "umask"))
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		if got := syscall.Umask(0o022); got != 0o022 {
			t.Errorf("umask %#o", got)
		}
	})
	t.Run("stale socket is replaced", func(t *testing.T) {
		p := filepath.Join(dir, "stale")
		staleSocket(t, p)
		l, err := listenUnix(p)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		if c, err := net.Dial("unix", p); err != nil {
			t.Errorf("dial: %v", err)
		} else {
			_ = c.Close()
		}
	})
	t.Run("our stale socket open to others is replaced", func(t *testing.T) {
		for _, mode := range []os.FileMode{0o666, 0o660, 0o755} {
			p := filepath.Join(dir, fmt.Sprintf("wide%o", mode))
			staleSocket(t, p)
			if err := os.Chmod(p, mode); err != nil {
				t.Fatal(err)
			}
			l, err := listenUnix(p)
			if err != nil {
				t.Fatalf("%#o: %v", mode, err)
			}
			fi, err := os.Lstat(p)
			_ = l.Close()
			if err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("%#o: now %v %v", mode, fi, err)
			}
		}
	})
	t.Run("live agent is kept", func(t *testing.T) {
		p := filepath.Join(dir, "live")
		listenAgent(t, p)
		_, err := listenUnix(p)
		if _, ok := err.(*alreadyRunningError); !ok {
			t.Fatalf("err %v", err)
		}
		if c, err := net.Dial("unix", p); err != nil {
			t.Errorf("first agent no longer reachable: %v", err)
		} else {
			_ = c.Close()
		}
	})
	t.Run("regular file is kept", func(t *testing.T) {
		p := filepath.Join(dir, "file")
		if err := os.WriteFile(p, []byte("precious"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := listenUnix(p); err == nil {
			t.Fatal("no error")
		}
		if b, _ := os.ReadFile(p); string(b) != "precious" {
			t.Errorf("file changed: %q", b)
		}
	})
	t.Run("missing parent", func(t *testing.T) {
		if _, err := listenUnix(filepath.Join(dir, "no", "such", "sock")); err == nil {
			t.Fatal("no error")
		}
	})
	t.Run("lock held by another process", func(t *testing.T) {
		old := lockTimeout
		lockTimeout = 200 * time.Millisecond
		t.Cleanup(func() { lockTimeout = old })
		d := filepath.Join(dir, "locked")
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		// flock locks belong to the open file description: this one competes
		// with the one listenUnix opens, as another process would.
		f, err := os.Open(d)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		_, err = listenUnix(filepath.Join(d, "sock"))
		if err == nil || !strings.Contains(err.Error(), "cannot lock") {
			t.Fatalf("err %v", err)
		}
		if el := time.Since(start); el > 3*time.Second {
			t.Errorf("waited %v", el)
		}
		if !gone(filepath.Join(d, "sock")) {
			t.Error("socket created without the lock")
		}
	})
}

func TestOpenLog(t *testing.T) {
	dir := shortDir(t)

	t.Run("new file is 0600", func(t *testing.T) {
		p := filepath.Join(dir, "new.log")
		f, err := openLog(p)
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%v %v", fi, err)
		}
	})
	t.Run("wide mode is narrowed", func(t *testing.T) {
		p := filepath.Join(dir, "wide.log")
		if err := os.WriteFile(p, []byte("old\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		//nolint:gosec // G302: the wide mode is the case under test
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
		f, err := openLog(p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString("new\n"); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%v %v", fi, err)
		}
		if b, _ := os.ReadFile(p); string(b) != "old\nnew\n" {
			t.Errorf("content %q", b)
		}
	})
	t.Run("symbolic link", func(t *testing.T) {
		target := filepath.Join(dir, "target")
		if err := os.WriteFile(target, []byte("precious"), 0o600); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, "link.log")
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		if f, err := openLog(p); err == nil {
			_ = f.Close()
			t.Fatal("no error")
		} else if !strings.Contains(err.Error(), "symbolic link") {
			t.Errorf("err %v", err)
		}
		if b, _ := os.ReadFile(target); string(b) != "precious" {
			t.Errorf("target changed: %q", b)
		}
	})
	t.Run("fifo", func(t *testing.T) {
		p := filepath.Join(dir, "fifo.log")
		if err := unix.Mkfifo(p, 0o600); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			f, err := openLog(p)
			if err == nil {
				_ = f.Close()
			}
			done <- err
		}()
		select {
		case err := <-done:
			// Without a reader the open fails with ENXIO, with one the
			// check refuses it: either way the agent never logs into it.
			if err == nil {
				t.Error("no error")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("open blocked on a FIFO")
		}
	})
}

func TestCheckLog(t *testing.T) {
	p := filepath.Join(shortDir(t), "fifo")
	if err := unix.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	w, err := os.OpenFile(p, os.O_WRONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if err := checkLog(w); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("err %v", err)
	}
}

func TestWriteEnv(t *testing.T) {
	var b bytes.Buffer
	writeEnv(&b, false, "/run/a.sock", 42)
	want := "SSH_AUTH_SOCK=/run/a.sock; export SSH_AUTH_SOCK;\nSSH_AGENT_PID=42; export SSH_AGENT_PID;\necho Agent pid 42;\n"
	if b.String() != want {
		t.Errorf("sh:\n%s", b.String())
	}
	b.Reset()
	writeEnv(&b, true, "/run/a.sock", 42)
	want = "setenv SSH_AUTH_SOCK /run/a.sock;\nsetenv SSH_AGENT_PID 42;\necho Agent pid 42;\n"
	if b.String() != want {
		t.Errorf("csh:\n%s", b.String())
	}
	b.Reset()
	writeEnv(&b, false, "/run/a.sock", 0)
	if strings.Contains(b.String(), "SSH_AGENT_PID") {
		t.Errorf("unknown pid printed:\n%s", b.String())
	}

	b.Reset()
	writeEnv(&b, false, "/tmp/my dir/a.sock", 42)
	if want := "SSH_AUTH_SOCK='/tmp/my dir/a.sock'; export SSH_AUTH_SOCK;\n"; !strings.HasPrefix(b.String(), want) {
		t.Errorf("sh with a space:\n%s", b.String())
	}
	b.Reset()
	writeEnv(&b, true, "/tmp/my dir/a.sock", 42)
	if want := "setenv SSH_AUTH_SOCK '/tmp/my dir/a.sock';\n"; !strings.HasPrefix(b.String(), want) {
		t.Errorf("csh with a space:\n%s", b.String())
	}
}

func TestShellQuote(t *testing.T) {
	for _, s := range []string{
		"/run/user/1000/moolticute-ssh-agent.socket",
		"/tmp/moolticute-ssh-agent123/agent.sock",
		"rel/a_b-c.d:e@f%g+h=i,j",
	} {
		if got := shellQuote(s); got != s {
			t.Errorf("%q quoted as %q", s, got)
		}
	}
	paths := []string{"/tmp/a b", "/tmp/$HOME", "/tmp/`id`", "/tmp/;x", `/tmp/\`, "/tmp/*", "/tmp/~x", "/tmp/a\"b", "/tmp/é", "/tmp/{a,b}", "/tmp/$(id)", "/tmp/a&b|c<d>e"}
	for _, s := range paths {
		if got := shellQuote(s); got != "'"+s+"'" {
			t.Errorf("%q quoted as %q", s, got)
		}
	}
	for _, sh := range []string{"sh", "bash", "zsh"} {
		if _, err := exec.LookPath(sh); err != nil {
			continue
		}
		for _, s := range paths {
			var b bytes.Buffer
			writeEnv(&b, false, s, 42)
			out, err := exec.Command(sh, "-c", `eval "$1" >/dev/null; printf %s "$SSH_AUTH_SOCK"`, "x", b.String()).Output()
			if err != nil || string(out) != s {
				t.Errorf("%s: eval of %q gives %q, %v", sh, b.String(), out, err)
			}
		}
	}
}

func TestCheckSocketPath(t *testing.T) {
	for _, s := range []string{"/tmp/a.sock", "/tmp/my dir/a.sock", "/tmp/$x/`y`", "/tmp/é"} {
		if err := checkSocketPath(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"/tmp/it's", "/tmp/a!b", "/tmp/a\nb", "/tmp/a\x01", "/tmp/a\x7f", "/tmp/a\tb", "/tmp/a\u0085"} {
		err := checkSocketPath(s)
		if err == nil || !errors.Is(err, errUsage) {
			t.Errorf("%q: %v", s, err)
		}
	}
}

// fishSetenv applies to a csh line what contrib/shell/mc-agent.fish does,
// with the regexes read from the script itself.
func fishSetenv(t *testing.T, line string) (name, value string, ok bool) {
	t.Helper()
	b, err := os.ReadFile("contrib/shell/mc-agent.fish")
	if err != nil {
		t.Fatal(err)
	}
	match := regexp.MustCompile(`string match --regex --groups-only '([^']*)'`).FindSubmatch(b)
	strip := regexp.MustCompile(`string replace --regex '([^']*)' '([^']*)'`).FindSubmatch(b)
	if match == nil || strip == nil {
		t.Fatal("fish script no longer has the expected commands")
	}
	// fish leaves \x27 alone inside single quotes; PCRE reads it as a quote.
	unescape := func(b []byte) string { return strings.ReplaceAll(string(b), `\x27`, "'") }
	m := regexp.MustCompile(unescape(match[1])).FindStringSubmatch(line)
	if m == nil {
		return "", "", false
	}
	re := regexp.MustCompile(unescape(strip[1]))
	return m[1], re.ReplaceAllString(m[2], strings.ReplaceAll(string(strip[2]), "$1", "${1}")), true
}

func TestFishScript(t *testing.T) {
	for _, s := range []string{"/run/user/1000/moolticute-ssh-agent.socket", "/tmp/my dir/a.sock", "/tmp/$x;`y`"} {
		var b bytes.Buffer
		writeEnv(&b, true, s, 42)
		lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
		if name, v, ok := fishSetenv(t, lines[0]); !ok || name != "SSH_AUTH_SOCK" || v != s {
			t.Errorf("%q: %q %q %v", lines[0], name, v, ok)
		}
		if name, v, ok := fishSetenv(t, lines[1]); !ok || name != "SSH_AGENT_PID" || v != "42" {
			t.Errorf("%q: %q %q %v", lines[1], name, v, ok)
		}
		if _, _, ok := fishSetenv(t, lines[2]); ok {
			t.Errorf("%q matched", lines[2])
		}
	}
}

func setStyle(t *testing.T, sh, csh bool, shell string) {
	t.Helper()
	oldSh, oldCsh := shOpt, cshOpt
	shOpt, cshOpt = &sh, &csh
	t.Setenv("SHELL", shell)
	t.Cleanup(func() { shOpt, cshOpt = oldSh, oldCsh })
}

func TestUseCsh(t *testing.T) {
	for _, c := range []struct {
		sh, csh bool
		shell   string
		want    bool
	}{
		{false, false, "/bin/bash", false},
		{false, false, "/bin/zsh", false},
		{false, false, "/bin/csh", true},
		{false, false, "/usr/bin/tcsh", true},
		{false, false, "", false},
		{true, false, "/bin/tcsh", false},
		{false, true, "/bin/bash", true},
	} {
		setStyle(t, c.sh, c.csh, c.shell)
		if got := useCsh(); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

func sleeper(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd
}

func TestKillAgent(t *testing.T) {
	old := processName
	t.Cleanup(func() { processName = old })

	t.Run("kills an mc-agent", func(t *testing.T) {
		cmd := sleeper(t)
		processName = func(int) (string, error) { return "mc-agent", nil }
		var b bytes.Buffer
		if err := killAgent(&b, strconv.Itoa(cmd.Process.Pid), false); err != nil {
			t.Fatal(err)
		}
		want := "unset SSH_AUTH_SOCK;\nunset SSH_AGENT_PID;\necho Agent pid " + strconv.Itoa(cmd.Process.Pid) + " killed;\n"
		if b.String() != want {
			t.Errorf("output:\n%s", b.String())
		}
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("process not terminated")
		}
	})
	t.Run("csh", func(t *testing.T) {
		cmd := sleeper(t)
		processName = func(int) (string, error) { return "mc-agent", nil }
		var b bytes.Buffer
		if err := killAgent(&b, strconv.Itoa(cmd.Process.Pid), true); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(b.String(), "unsetenv SSH_AUTH_SOCK;\nunsetenv SSH_AGENT_PID;\n") {
			t.Errorf("output:\n%s", b.String())
		}
	})
	t.Run("another program", func(t *testing.T) {
		cmd := sleeper(t)
		processName = func(int) (string, error) { return "ssh-agent", nil }
		var b bytes.Buffer
		if err := killAgent(&b, strconv.Itoa(cmd.Process.Pid), false); err == nil {
			t.Fatal("no error")
		}
		if b.Len() != 0 {
			t.Errorf("output: %q", b.String())
		}
		if err := cmd.Process.Signal(syscall.Signal(0)); err != nil {
			t.Errorf("process of another program was killed: %v", err)
		}
	})
	t.Run("process gone during the check", func(t *testing.T) {
		cmd := sleeper(t)
		processName = func(int) (string, error) {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return "mc-agent", nil
		}
		err := killAgent(&bytes.Buffer{}, strconv.Itoa(cmd.Process.Pid), false)
		if runtime.GOOS == "linux" && (err == nil || !strings.Contains(err.Error(), "exited during the check")) {
			t.Errorf("err %v", err)
		}
	})
	t.Run("bad pids", func(t *testing.T) {
		processName = func(int) (string, error) { return "mc-agent", nil }
		for _, p := range []string{"", "abc", "0", "1", "-5"} {
			if err := killAgent(&bytes.Buffer{}, p, false); err == nil {
				t.Errorf("%q: no error", p)
			}
		}
	})
}

func TestCommandName(t *testing.T) {
	cmd := sleeper(t)
	name, err := commandName(cmd.Process.Pid)
	if err != nil || name != "sleep" {
		t.Errorf("%q, %v", name, err)
	}
}

// mcAgent runs the real binary against srv, never against a real Moolticute.
func mcAgent(t *testing.T, srv *mctest.Server, env []string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binPath, append([]string{"-m", srv.URL()}, args...)...)
	cmd.Env = append(os.Environ(), "SSH_AGENT_PID=", "SSH_AUTH_SOCK=", "MC_AGENT_TMPDIR=")
	cmd.Env = append(cmd.Env, env...)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	// Output of a daemon that kept the pipe open would make Run wait for it.
	err := cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return o.String(), e.String(), code
}

var envRe = regexp.MustCompile(`(?m)^SSH_AUTH_SOCK=(.*); export SSH_AUTH_SOCK;\nSSH_AGENT_PID=(\d+); export SSH_AGENT_PID;\necho Agent pid (\d+);\n$`)

func parseEnv(t *testing.T, out string) (sock string, pid int) {
	t.Helper()
	m := envRe.FindStringSubmatch(out)
	if m == nil || m[2] != m[3] {
		t.Fatalf("not an agent environment: %q", out)
	}
	pid, _ = strconv.Atoi(m[2])
	// A daemon left running by a failed assertion would outlive the tests.
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGTERM) })
	return m[1], pid
}

func gone(path string) bool {
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

func TestBackgroundAgentWithAddress(t *testing.T) {
	srv := mctest.New(t)
	dir := shortDir(t)
	sock := filepath.Join(dir, "agent.sock")
	logPath := filepath.Join(dir, "agent.log")

	out, errOut, code := mcAgent(t, srv, []string{"SHELL=/bin/bash"}, "--address", sock, "--log-file", logPath)
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	gotSock, pid := parseEnv(t, out)
	if gotSock != sock {
		t.Errorf("socket %q", gotSock)
	}
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("daemon %d: %v", pid, err)
	}
	fi, err := os.Stat(sock)
	if err != nil || fi.Mode().Perm() != 0o600 || fi.Mode().Type() != os.ModeSocket {
		t.Fatalf("socket: %v %v", fi, err)
	}
	if sid, err := unix.Getsid(pid); err != nil || sid != pid {
		t.Errorf("daemon session %d (%v), want its own %d", sid, err, pid)
	}

	// The second start reuses the first agent.
	out2, errOut, code := mcAgent(t, srv, []string{"SHELL=/bin/bash"}, "--address", sock)
	if code != 0 || errOut != "" {
		t.Fatalf("second start: exit %d, stderr %q", code, errOut)
	}
	if _, pid2 := parseEnv(t, out2); pid2 != pid {
		t.Errorf("second start gave pid %d, first was %d", pid2, pid)
	}

	// It answers the agent protocol without touching the device.
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := agent.NewClient(c).Extension("query", nil); err == nil {
		t.Log("extension accepted")
	}

	out3, _, code := mcAgent(t, srv, []string{"SSH_AGENT_PID=" + strconv.Itoa(pid), "SHELL=/bin/tcsh"}, "-k")
	if code != 0 || !strings.Contains(out3, "unsetenv SSH_AGENT_PID;") || !strings.Contains(out3, "killed;") {
		t.Fatalf("-k: exit %d, %q", code, out3)
	}
	if !gone(sock) {
		t.Error("socket still there after -k")
	}
	if b, _ := os.ReadFile(logPath); len(b) != 0 {
		t.Logf("log: %s", b)
	}
}

func TestBackgroundAgentWithoutAddress(t *testing.T) {
	srv := mctest.New(t)
	out, errOut, code := mcAgent(t, srv, []string{"SHELL=/bin/tcsh"})
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	m := regexp.MustCompile(`setenv SSH_AUTH_SOCK (\S+);\nsetenv SSH_AGENT_PID (\d+);\necho Agent pid \d+;\n`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("csh output: %q", out)
	}
	sock, pid := m[1], 0
	pid, _ = strconv.Atoi(m[2])
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGTERM) })

	dir := filepath.Dir(sock)
	fi, err := os.Stat(dir)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("directory: %v %v", fi, err)
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if !gone(dir) {
		t.Errorf("temporary directory %s still there after SIGTERM", dir)
	}
}

func TestBackgroundAgentSignals(t *testing.T) {
	srv := mctest.New(t)
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			sock := filepath.Join(shortDir(t), "agent.sock")
			out, _, code := mcAgent(t, srv, nil, "-s", "--address", sock)
			if code != 0 {
				t.Fatalf("exit %d", code)
			}
			_, pid := parseEnv(t, out)
			if err := syscall.Kill(pid, sig); err != nil {
				t.Fatal(err)
			}
			if !gone(sock) {
				t.Errorf("socket still there after %v", sig)
			}
		})
	}
}

func TestBackgroundAgentStaleSocket(t *testing.T) {
	srv := mctest.New(t)
	sock := filepath.Join(shortDir(t), "agent.sock")
	staleSocket(t, sock)
	out, errOut, code := mcAgent(t, srv, nil, "-s", "--address", sock)
	if code != 0 || errOut != "" {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	_, pid := parseEnv(t, out)
	if c, err := net.Dial("unix", sock); err != nil {
		t.Errorf("dial: %v", err)
	} else {
		_ = c.Close()
	}
	_ = syscall.Kill(pid, syscall.SIGTERM)
}

// An agent of an older version, whose socket was created with the umask, is
// still reused, with a warning.
func TestBackgroundAgentReusesOpenSocket(t *testing.T) {
	srv := mctest.New(t)
	sock := filepath.Join(shortDir(t), "open.sock")
	// The fake agent runs in the test process: the pid printed is ours, so
	// parseEnv, which kills it, must not be used here.
	fakeAgent(t, sock, 0o666)
	for _, mode := range [][]string{{"-s"}, {"--no-fork"}} {
		out, errOut, code := mcAgent(t, srv, []string{"SHELL=/bin/sh"}, append(mode, "--address", sock)...)
		if code != 0 || !strings.HasPrefix(out, "SSH_AUTH_SOCK="+sock+";") || !strings.Contains(out, "SSH_AGENT_PID="+strconv.Itoa(os.Getpid())+";") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", mode, code, out, errOut)
		}
		if !strings.Contains(errOut, "lets other users connect") || !strings.Contains(errOut, "mode 0666") {
			t.Errorf("%v: stderr %q", mode, errOut)
		}
	}
	if fi, err := os.Lstat(sock); err != nil || fi.Mode().Perm() != 0o666 {
		t.Errorf("socket of the running agent changed: %v %v", fi, err)
	}
}

func TestBackgroundAgentRefusals(t *testing.T) {
	srv := mctest.New(t)
	dir := shortDir(t)

	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, errOut, code := mcAgent(t, srv, nil, "-s", "--address", file); code == 0 || out != "" || !strings.Contains(errOut, "not a socket") {
		t.Errorf("regular file: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	if b, _ := os.ReadFile(file); string(b) != "precious" {
		t.Errorf("file changed: %q", b)
	}

	// The daemon dies at startup: the parent must say so instead of printing
	// an environment that points nowhere.
	if out, errOut, code := mcAgent(t, srv, nil, "-s", "--address", filepath.Join(dir, "no", "dir", "sock")); code == 0 || out != "" || errOut == "" {
		t.Errorf("missing directory: exit %d, stdout %q, stderr %q", code, out, errOut)
	}

	if _, _, code := mcAgent(t, srv, nil, "-k"); code == 0 {
		t.Error("-k without SSH_AGENT_PID succeeded")
	}

	link := filepath.Join(dir, "link.sock")
	listenAgent(t, filepath.Join(dir, "target.sock"))
	if err := os.Symlink(filepath.Join(dir, "target.sock"), link); err != nil {
		t.Fatal(err)
	}
	if out, errOut, code := mcAgent(t, srv, nil, "-s", "--address", link); code != 1 || out != "" || !strings.Contains(errOut, "symbolic link") {
		t.Errorf("link: exit %d, stdout %q, stderr %q", code, out, errOut)
	}

	for _, bad := range []string{"it's.sock", "a!b.sock", "a\nb.sock"} {
		p := filepath.Join(dir, bad)
		if out, errOut, code := mcAgent(t, srv, nil, "-s", "--address", p); code != 2 || out != "" || !strings.Contains(errOut, "cannot be quoted") {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", bad, code, out, errOut)
		}
		if !gone(p) {
			t.Errorf("%q created", bad)
		}
	}
}

// The profile snippet must survive a socket path with a space, and split
// MC_AGENT_ARGS into words, in every shell it is written for.
func TestShellProfileSnippet(t *testing.T) {
	srv := mctest.New(t)
	sock := filepath.Join(shortDir(t), "my dir", "agent.sock")
	if err := os.Mkdir(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}
	script, err := filepath.Abs("contrib/shell/mc-agent.sh")
	if err != nil {
		t.Fatal(err)
	}
	// -f keeps zsh away from the user's startup files.
	for _, sh := range [][]string{{"sh"}, {"bash"}, {"zsh", "-f"}} {
		if _, err := exec.LookPath(sh[0]); err != nil {
			continue
		}
		t.Run(sh[0], func(t *testing.T) {
			logFile := filepath.Join(filepath.Dir(filepath.Dir(sock)), sh[0]+".log")
			args := append(sh[1:], "-c", `. "$1"; printf '%s\n%s\n' "$SSH_AUTH_SOCK" "$SSH_AGENT_PID"`, "x", script)
			cmd := exec.Command(sh[0], args...)
			cmd.Env = append(os.Environ(),
				"PATH="+filepath.Dir(binPath)+":"+os.Getenv("PATH"),
				"MC_AGENT_SOCK="+sock,
				"MC_AGENT_ARGS=--log-file "+logFile+" -m "+srv.URL(),
				"SSH_AUTH_SOCK=", "SSH_AGENT_PID=", "MC_AGENT_TMPDIR=", "BASH_ENV=", "ENV=", "SHELL=/bin/"+sh[0])
			out, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
			if len(lines) != 2 || lines[0] != sock {
				t.Fatalf("output %q", out)
			}
			pid, err := strconv.Atoi(lines[1])
			if err != nil || pid <= 1 {
				t.Fatalf("pid %q", lines[1])
			}
			t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGTERM) })
			if c, err := net.Dial("unix", sock); err != nil {
				t.Errorf("dial: %v", err)
			} else {
				_ = c.Close()
			}
			if _, err := os.Stat(logFile); err != nil {
				t.Errorf("MC_AGENT_ARGS not split: %v", err)
			}
		})
	}
}

func TestGlobalFlagsDoNotShadowCliAction(t *testing.T) {
	srv := device(t, "all")
	out, _, code := run(t, "-m", srv.URL(), "-p", "cli", "-c", "list")
	if code != 0 || out == "" {
		t.Errorf("exit %d, stdout %q", code, out)
	}
}

// The foreground daemon announces its environment like `ssh-agent -D` once
// the socket answers.
func TestNoForkPrintsEnvironment(t *testing.T) {
	srv := mctest.New(t)
	for _, tc := range []struct {
		shell string
		want  []string
	}{
		{"/bin/bash", []string{"SSH_AUTH_SOCK=%s; export SSH_AUTH_SOCK;", "SSH_AGENT_PID=%d; export SSH_AGENT_PID;", "echo Agent pid %d;"}},
		{"/bin/tcsh", []string{"setenv SSH_AUTH_SOCK %s;", "setenv SSH_AGENT_PID %d;", "echo Agent pid %d;"}},
	} {
		t.Run(filepath.Base(tc.shell), func(t *testing.T) {
			sock := filepath.Join(shortDir(t), "a.sock")
			cmd := exec.Command(binPath, "-m", srv.URL(), "--no-fork", "--address", sock)
			cmd.Env = append(os.Environ(), "SHELL="+tc.shell, "MC_AGENT_TMPDIR=")
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			pid := cmd.Process.Pid
			waited := make(chan struct{})
			go func() { _ = cmd.Wait(); close(waited) }()
			t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGTERM) })

			lines := make(chan string, 8)
			go func() {
				sc := bufio.NewScanner(stdout)
				for sc.Scan() {
					lines <- sc.Text()
				}
				close(lines)
			}()
			for i, w := range tc.want {
				w = strings.Replace(w, "%s", sock, 1)
				var line string
				select {
				case line = <-lines:
				case <-time.After(10 * time.Second):
					t.Fatalf("no line %d on stdout", i)
				}
				if want := strings.Replace(w, "%d", strconv.Itoa(pid), 1); line != want {
					t.Errorf("line %d = %q, want %q", i, line, want)
				}
			}
			// The line is printed only once the socket is listening.
			fi, err := os.Stat(sock)
			if err != nil || fi.Mode().Type() != os.ModeSocket {
				t.Fatalf("socket: %v %v", fi, err)
			}

			// A second foreground start finds the live agent and announces it.
			out, errOut, code := mcAgent(t, srv, []string{"SHELL=" + tc.shell}, "--no-fork", "--address", sock)
			if code != 0 || errOut != "" || !strings.Contains(out, strconv.Itoa(pid)) {
				t.Errorf("second start: exit %d, stdout %q, stderr %q", code, out, errOut)
			}

			if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			select {
			case <-waited:
			case <-time.After(10 * time.Second):
				t.Fatal("daemon did not stop")
			}
			if !gone(sock) {
				t.Error("socket left behind")
			}
		})
	}
}

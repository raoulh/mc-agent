//go:build !windows

package main

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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

func listenAgent(t *testing.T, path string) net.Listener {
	t.Helper()
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	serveKeyring(t, l)
	return l
}

// staleSocket leaves a socket file behind with nobody listening.
func staleSocket(t *testing.T, path string) {
	t.Helper()
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = l.Close()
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
		l, err := net.Listen("unix", p)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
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

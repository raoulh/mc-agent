package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/raoulh/mc-agent/internal/moolticute"
	"github.com/raoulh/mc-agent/internal/moolticute/mctest"
	"github.com/raoulh/mc-agent/internal/store"
)

var ed25519Key = filepath.Join(legacyDir, "keys", "ed25519")

func writesDevice(srv *mctest.Server) bool {
	return slices.Contains(srv.Requests(), "set_data_node")
}

func TestCLIExitCodes(t *testing.T) {
	const jsonErr = `{"error":true,`
	locked := func(s *mctest.Server) { s.SetStatus("Locked") }
	mini := func(s *mctest.Server) { s.SetHardware("mini") }
	refused := func(s *mctest.Server) { s.Refuse(true) }

	for _, tc := range []struct {
		name  string
		node  string
		setup func(*mctest.Server)
		args  []string
		code  int
		out   string // stdout prefix
		write bool
		err   string // in stderr
	}{
		{"list", "all", nil, []string{"cli", "-c", "list"}, exitOK, `[{"PublicKey"`, false, ""},
		{"list locked", "all", locked, []string{"cli", "-c", "list"}, exitNotReady, jsonErr, false, ""},
		{"list unplugged", "all", func(s *mctest.Server) { s.Unplug(true) }, []string{"cli", "-c", "list"}, exitNotReady, jsonErr, false, ""},
		{"list in memory mode", "all", func(s *mctest.Server) { s.SetMemoryMode(true) }, []string{"cli", "-c", "list"}, exitNotReady, jsonErr, false, ""},
		{"list refused", "all", refused, []string{"cli", "-c", "list"}, exitRefused, jsonErr, false, ""},
		{"list refused on Mini", "all", func(s *mctest.Server) { mini(s); refused(s) }, []string{"cli", "-c", "list"}, exitOK, "[]\n", false, ""},
		{"list timeout", "all", func(s *mctest.Server) { s.Silent(true) }, []string{"--timeout", "300ms", "cli", "-c", "list"}, exitTimeout, jsonErr, false, ""},
		{"public locked", "all", locked, []string{"public"}, exitNotReady, "", false, "Error:"},
		{"public out of range", "all", nil, []string{"public", "7"}, exitError, "", false, "Error:"},
		{"private refused", "all", refused, []string{"private", "0"}, exitRefused, "", false, "Error:"},
		{"cli add on Mini", "", mini, []string{"cli", "-c", "add", "--key", ed25519Key}, exitRefused, jsonErr, false, ""},
		{"add on Mini without terminal", "", mini, []string{"add", ed25519Key}, exitRefused, "", false, "Errors collected:"},
		{"add --init on Mini", "", mini, []string{"add", "--init", ed25519Key}, exitOK, "Key added successfully", true, ""},
		{"add --init on a readable device", "empty", nil, []string{"add", "--init", ed25519Key}, exitOK, "Key added successfully", true, ""},
		{"cli add locked", "empty", locked, []string{"cli", "-c", "add", "--key", ed25519Key}, exitNotReady, jsonErr, false, ""},
		{"cli add refused", "empty", refused, []string{"cli", "-c", "add", "--key", ed25519Key}, exitRefused, jsonErr, false, ""},
		{"delete on Mini", "", mini, []string{"delete", "0"}, exitRefused, "", false, "Failed to delete key"},
		{"cli delete on Mini", "", mini, []string{"cli", "-c", "delete", "--num", "0"}, exitRefused, jsonErr, false, ""},
		{"delete --all locked", "all", locked, []string{"delete", "--yes", "--all"}, exitNotReady, "", false, "Failed to delete key"},
		{"unknown cli action", "all", nil, []string{"cli", "-c", "bogus"}, exitUsage, jsonErr, false, ""},
		{"unknown option", "all", nil, []string{"public", "--bogus"}, exitUsage, "", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := device(t, tc.node)
			if tc.setup != nil {
				tc.setup(srv)
			}
			out, errOut, code := run(t, append([]string{"-m", srv.URL()}, tc.args...)...)
			t.Logf("stdout %q\nstderr %q", out, errOut)
			if code != tc.code || !strings.HasPrefix(out, tc.out) || tc.out == "" && out != "" || !strings.Contains(errOut, tc.err) {
				t.Errorf("exit %d, stdout %q, stderr %q", code, out, errOut)
			}
			if got := writesDevice(srv); got != tc.write {
				t.Errorf("device written: %v, want %v", got, tc.write)
			}
			if tc.write {
				if got, _ := srv.Node(store.Service); got != nodeFixture(t, "ed25519") {
					t.Error("stored node differs from the legacy encoding")
				}
			}
		})
	}
}

func TestCLIUnreachable(t *testing.T) {
	out, _, code := run(t, "-m", "ws://127.0.0.1:1", "cli", "-c", "list")
	if code != exitUnreachable || !strings.HasPrefix(out, `{"error":true,`) {
		t.Errorf("exit %d, stdout %q", code, out)
	}
}

func TestCLIAddPartial(t *testing.T) {
	srv := device(t, "empty")
	missing := filepath.Join(t.TempDir(), "missing")
	out, errOut, code := run(t, "-m", srv.URL(), "add", ed25519Key, missing)
	if code != exitOK || out != "Key added successfully\n" {
		t.Fatalf("exit %d, stdout %q", code, out)
	}
	if !strings.Contains(errOut, "Warning: ["+missing+"] Failed to read file") {
		t.Errorf("skipped file not reported on stderr: %q", errOut)
	}
}

func TestAddConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		hw     string
		opts   func(confirm func(string) bool) addOpts
		answer bool
		asked  int
		write  bool
	}{
		{"yes", "mini", func(c func(string) bool) addOpts { return addOpts{confirm: c} }, true, 1, true},
		{"no", "mini", func(c func(string) bool) addOpts { return addOpts{confirm: c} }, false, 1, false},
		{"nobody to ask", "mini", func(func(string) bool) addOpts { return addOpts{} }, true, 0, false},
		{"--init asks nothing", "mini", func(c func(string) bool) addOpts { return addOpts{init: true, confirm: c} }, false, 0, true},
		{"missing node proven", "ble", func(c func(string) bool) addOpts { return addOpts{confirm: c} }, false, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := mctest.New(t)
			srv.SetHardware(tc.hw)
			var prompts []string
			confirm := func(p string) bool {
				prompts = append(prompts, p)
				return tc.answer
			}
			var out, errOut bytes.Buffer
			err := addKeysCommand(&out, &errOut, &moolticute.Client{URL: srv.URL()}, []string{ed25519Key}, tc.opts(confirm))
			if len(prompts) != tc.asked {
				t.Errorf("asked %d times, want %d", len(prompts), tc.asked)
			}
			if len(prompts) > 0 && !strings.Contains(prompts[0], "erases them") {
				t.Errorf("prompt does not explain the risk: %q", prompts[0])
			}
			if got := writesDevice(srv); got != tc.write {
				t.Fatalf("device written: %v, want %v (%v)", got, tc.write, err)
			}
			if !tc.write && exitCode(err) != exitRefused {
				t.Errorf("exit code %d for %v", exitCode(err), err)
			}
			if !tc.write && !strings.Contains(errOut.String(), "mc-agent add --init") {
				t.Errorf("refusal does not tell how to store the first key: %q", errOut.String())
			}
			if !tc.write && out.Len() != 0 {
				t.Errorf("error on stdout: %q", out.String())
			}
		})
	}
}

func TestAskYesNo(t *testing.T) {
	for in, want := range map[string]bool{
		"y\n": true, "yes\n": true, " Y \n": true, "YES": true,
		"\n": false, "": false, "n\n": false, "yess\n": false, "o\n": false,
	} {
		var out bytes.Buffer
		if got := askYesNo(strings.NewReader(in), &out, "Continue? "); got != want {
			t.Errorf("%q: %v, want %v", in, got, want)
		}
		if out.String() != "Continue? " {
			t.Errorf("prompt %q", out.String())
		}
	}
}

func TestExitCode(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code int
	}{
		{nil, exitOK},
		{errors.New("boom"), exitError},
		{fmt.Errorf("%w: x", errUsage), exitUsage},
		{fmt.Errorf("a: %w", moolticute.ErrUnreachable), exitUnreachable},
		{fmt.Errorf("a: %w", moolticute.ErrNotReady), exitNotReady},
		{fmt.Errorf("a: %w", moolticute.ErrRefused), exitRefused},
		{fmt.Errorf("a: %w", moolticute.ErrAmbiguous), exitRefused},
		{fmt.Errorf("a: %w", context.DeadlineExceeded), exitTimeout},
		{errorCollector{errors.New("skipped"), fmt.Errorf("load: %w", moolticute.ErrNotReady)}, exitNotReady},
	} {
		if got := exitCode(tc.err); got != tc.code {
			t.Errorf("%v: %d, want %d", tc.err, got, tc.code)
		}
	}
}

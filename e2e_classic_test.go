//go:build e2e

package main

import (
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/raoulh/mc-agent/internal/moolticute/mctest"
	"github.com/raoulh/mc-agent/internal/store"
)

// classicKey is a fixture key copied under a directory of the test.
type classicKey struct {
	path    string // private key, mode 0600
	pubOnly string // public key alone, so that ssh must go through the agent
	pubLine []byte // authorized_keys line
	pub     ssh.PublicKey
}

// newClassicKey copies a legacy fixture: git does not keep the 0600 mode
// that ssh-add demands, and the fixtures have no .pub file.
func newClassicKey(t *testing.T, dir, fixtureName string) classicKey {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(legacyDir, "keys", fixtureName))
	if err != nil {
		t.Fatal(err)
	}
	k := classicKey{path: filepath.Join(dir, fixtureName), pubOnly: filepath.Join(dir, "pub", fixtureName+".pub")}
	if err := os.WriteFile(k.path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	k.pubLine = []byte(sshTool(t, os.Environ(), "", "ssh-keygen", "-y", "-f", k.path))
	for _, p := range []string{k.path + ".pub", k.pubOnly} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, k.pubLine, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if k.pub, _, _, _, err = ssh.ParseAuthorizedKey(k.pubLine); err != nil {
		t.Fatal(err)
	}
	return k
}

func storedEntries(t *testing.T, srv *mctest.Server) []store.Entry {
	t.Helper()
	node, ok := srv.Node(store.Service)
	if !ok {
		return nil
	}
	blobs, err := store.DecodeNode(node)
	if err != nil {
		t.Fatal(err)
	}
	entries := make([]store.Entry, len(blobs))
	for i, b := range blobs {
		if entries[i] = store.ParseEntry(b); entries[i].Key == nil {
			t.Fatalf("stored entry %d is not a key: %v", i, entries[i].Err)
		}
	}
	return entries
}

func TestE2EClassicKeys(t *testing.T) {
	sha2 := []string{"rsa-sha2-256", "rsa-sha2-512"}
	for _, tc := range []struct {
		fixture string
		typ     string
		algs    []string
	}{
		{"ed25519", ssh.KeyAlgoED25519, nil},
		{"ecdsa-256", ssh.KeyAlgoECDSA256, nil},
		{"ecdsa-384", ssh.KeyAlgoECDSA384, nil},
		{"ecdsa-521", ssh.KeyAlgoECDSA521, nil},
		{"rsa-2048", ssh.KeyAlgoRSA, sha2},
		{"rsa-4096", ssh.KeyAlgoRSA, sha2},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			dir := t.TempDir()
			key := newClassicKey(t, dir, tc.fixture)
			srv := mctest.New(t)
			sock, _ := startAgent(t, srv)
			env := e2eEnv(sock)

			sshTool(t, env, "", "ssh-add", key.path)
			entries := storedEntries(t, srv)
			if len(entries) != 1 || entries[0].Type != tc.typ || entries[0].Key.Comment == "" {
				t.Fatalf("stored on the device: %+v", entries)
			}
			if pub, err := store.PublicKey(entries[0].Key.PrivateKey); err != nil || string(pub.Marshal()) != string(key.pub.Marshal()) {
				t.Errorf("the key stored on the device is not the key added (%v)", err)
			}

			short := strings.Join(strings.Fields(string(key.pubLine))[:2], " ")
			if list := sshTool(t, env, "", "ssh-add", "-L"); !strings.HasPrefix(list, short+" ") {
				t.Errorf("ssh-add -L: %q, want %q", list, short)
			}
			if list := sshTool(t, env, "", "ssh-add", "-l"); !strings.Contains(list, ssh.FingerprintSHA256(key.pub)) {
				t.Errorf("ssh-add -l: %q", list)
			}

			// -U makes ssh-keygen sign with the agent; the private key is not next to pubOnly.
			data := filepath.Join(dir, "data")
			if err := os.WriteFile(data, []byte("signed by the agent\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			sshTool(t, env, "", "ssh-keygen", "-Y", "sign", "-U", "-f", key.pubOnly, "-n", "file", data)
			signers := filepath.Join(dir, "allowed_signers")
			if err := os.WriteFile(signers, []byte("e2e@test "+short+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			sshTool(t, env, "signed by the agent\n", "ssh-keygen", "-Y", "verify", "-f", signers, "-I", "e2e@test", "-n", "file", "-s", data+".sig")

			if tc.algs == nil {
				log, ok := sshdLogin(t, dir, sock, key.pubOnly, key.pubLine, "")
				if ok && !strings.Contains(log, "Accepted publickey") {
					t.Errorf("sshd did not accept the key:\n%s", log)
				}
				return
			}
			// sshd accepts only one RSA signature algorithm per run, so a wrong
			// flag handling by the agent fails the login.
			conn, err := net.Dial("unix", sock)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			ag := agent.NewClient(conn)
			for _, alg := range tc.algs {
				flag := agent.SignatureFlagRsaSha256
				if alg == "rsa-sha2-512" {
					flag = agent.SignatureFlagRsaSha512
				}
				sig, err := ag.SignWithFlags(key.pub, []byte("rsa data"), flag)
				if err != nil {
					t.Fatalf("%s: %v", alg, err)
				}
				if sig.Format != alg || key.pub.Verify([]byte("rsa data"), sig) != nil {
					t.Errorf("%s: got a %s signature, verify: %v", alg, sig.Format, key.pub.Verify([]byte("rsa data"), sig))
				}
				if _, ok := sshdLogin(t, dir, sock, key.pubOnly, key.pubLine, "PubkeyAcceptedAlgorithms "+alg+"\n"); !ok {
					break
				}
			}
		})
	}
}

// Removing from the agent never writes the device: the keys stay on it.
func TestE2ERemoveKeepsDevice(t *testing.T) {
	dir := t.TempDir()
	a := newClassicKey(t, dir, "ed25519")
	b := newClassicKey(t, dir, "ecdsa-256")
	srv := mctest.New(t)
	sock, _ := startAgent(t, srv)
	env := e2eEnv(sock)
	sshTool(t, env, "", "ssh-add", a.path, b.path)
	node, _ := srv.Node(store.Service)
	writes := len(srv.Received())
	if len(storedEntries(t, srv)) != 2 {
		t.Fatalf("both keys are not on the device")
	}

	sshTool(t, env, "", "ssh-add", "-d", a.path)
	list := sshTool(t, env, "", "ssh-add", "-l")
	if strings.Contains(list, ssh.FingerprintSHA256(a.pub)) || !strings.Contains(list, ssh.FingerprintSHA256(b.pub)) {
		t.Errorf("after -d: %q", list)
	}

	sshTool(t, env, "", "ssh-add", "-D")
	cmd := exec.Command("ssh-add", "-l")
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "no identities") {
		t.Errorf("after -D: %v %q", err, out)
	}

	if got, _ := srv.Node(store.Service); got != node || len(srv.Received()) != writes {
		t.Error("the device was written by ssh-add -d / -D")
	}
}

func TestE2EConstraintRefused(t *testing.T) {
	dir := t.TempDir()
	key := newClassicKey(t, dir, "ed25519")
	srv := mctest.New(t)
	sock, _ := startAgent(t, srv)

	cmd := exec.Command("ssh-add", "-t", "60", key.path)
	cmd.Env = e2eEnv(sock)
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("ssh-add -t accepted the key: %s", out)
	}
	if n := len(srv.Received()); n != 0 {
		t.Errorf("device written %d times", n)
	}
	if list := exec.Command("ssh-add", "-L"); true {
		list.Env = e2eEnv(sock)
		if out, _ := list.CombinedOutput(); strings.Contains(string(out), "ssh-ed25519") {
			t.Errorf("the key is in the agent: %s", out)
		}
	}
}

// After -d of inactivity the agent forgets its keys and the next request
// reads the device again, so a key added meanwhile on the device shows up.
func TestE2EReloadAfterExpiry(t *testing.T) {
	dir := t.TempDir()
	a := newClassicKey(t, dir, "ed25519")
	b := newClassicKey(t, dir, "ecdsa-256")
	srv := mctest.New(t)
	sock, _ := startAgentWith(t, srv, "-d", "1s")
	env := e2eEnv(sock)
	sshTool(t, env, "", "ssh-add", a.path)

	priv, err := ssh.ParseRawPrivateKey(mustRead(t, b.path))
	if err != nil {
		t.Fatal(err)
	}
	blob, err := store.MarshalKey(priv, "added on the device")
	if err != nil {
		t.Fatal(err)
	}
	node, _ := srv.Node(store.Service)
	blobs, err := store.DecodeNode(node)
	if err != nil {
		t.Fatal(err)
	}
	node, err = store.EncodeNode(append(blobs, blob))
	if err != nil {
		t.Fatal(err)
	}
	srv.SetNode(store.Service, node)

	time.Sleep(2500 * time.Millisecond)
	list := sshTool(t, env, "", "ssh-add", "-l")
	if !strings.Contains(list, ssh.FingerprintSHA256(a.pub)) || !strings.Contains(list, ssh.FingerprintSHA256(b.pub)) {
		t.Errorf("keys after expiry: %q", list)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ssh-add loads key-cert.pub next to the key: the agent then holds the
// certificate, and sshd trusts the CA instead of the key. For a certificate
// with a limited validity, ssh-add also sends a lifetime that covers it.
func TestE2ECertificate(t *testing.T) {
	for _, c := range []struct{ name, validity string }{
		{"no expiry", ""},
		{"one hour", "+1h"},
	} {
		t.Run(c.name, func(t *testing.T) { testE2ECertificate(t, c.validity) })
	}
}

func testE2ECertificate(t *testing.T, validity string) {
	dir := t.TempDir()
	key := newClassicKey(t, dir, "ed25519")
	env := os.Environ()
	ca := filepath.Join(dir, "ca")
	sshTool(t, env, "", "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", ca)
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	sign := []string{"-q", "-s", ca, "-I", "e2e-cert", "-n", u.Username}
	if validity != "" {
		sign = append(sign, "-V", validity)
	}
	sshTool(t, env, "", "ssh-keygen", append(sign, key.path+".pub")...)
	certPath := key.path + "-cert.pub"
	certData, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}

	srv := mctest.New(t)
	sock, _ := startAgent(t, srv)
	env = e2eEnv(sock)
	sshTool(t, env, "", "ssh-add", key.path)

	// ssh-add sends the plain key, then the certificate.
	entries := storedEntries(t, srv)
	if len(entries) != 2 || entries[0].Type != ssh.KeyAlgoED25519 || entries[0].Key.Certificate != nil ||
		entries[1].Type != ssh.CertAlgoED25519v01 || entries[1].Key.Certificate == nil {
		t.Fatalf("stored on the device: %+v", entries)
	}
	if list := sshTool(t, env, "", "ssh-add", "-L"); !strings.Contains(list, strings.Join(strings.Fields(string(certData))[:2], " ")+" ") {
		t.Errorf("ssh-add -L does not list the certificate: %q", list)
	}

	// No authorized_keys entry: only the CA can let the user in.
	log, ok := sshdLogin(t, dir, sock, key.pubOnly, nil, "TrustedUserCAKeys "+ca+".pub\n", "-o", "CertificateFile="+certPath)
	if ok && (!strings.Contains(log, "Accepted publickey") || !strings.Contains(log, "ED25519-CERT")) {
		t.Errorf("sshd did not accept the certificate:\n%s", log)
	}
}

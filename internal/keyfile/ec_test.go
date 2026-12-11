package keyfile

import (
	"bytes"
	"crypto/ecdsa"
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// The fixtures were made with openssl ecparam -param_enc explicit, the layout
// of PEM keys from the macOS ssh-keygen.
func TestExplicitCurveKeys(t *testing.T) {
	for _, tc := range []struct {
		file    string
		bits    int
		prompts int
	}{
		{"testdata/ec256_explicit.pem", 256, 0},
		{"testdata/ec384_explicit_enc.pem", 384, 1},
		{"testdata/ec521_explicit.pem", 521, 0},
	} {
		t.Run(tc.file, func(t *testing.T) {
			f := &fakeAsk{answers: []string{passphrase}}
			priv, _, err := LoadWith(tc.file, f.ask)
			if err != nil {
				t.Fatal(err)
			}
			k, ok := priv.(*ecdsa.PrivateKey)
			if !ok || k.Curve.Params().BitSize != tc.bits {
				t.Fatalf("got %T", priv)
			}
			if len(f.prompts) != tc.prompts {
				t.Errorf("prompts %q", f.prompts)
			}
			pub, err := ssh.NewPublicKey(&k.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(tc.file + ".pub")
			if err != nil {
				t.Fatal(err)
			}
			if got := ssh.MarshalAuthorizedKey(pub); !bytes.Equal(bytes.TrimSpace(got), bytes.TrimSpace(want)) {
				t.Errorf("public key\n got %s\nwant %s", got, want)
			}
		})
	}
}

func TestExplicitCurveWrongPassphrase(t *testing.T) {
	f := &fakeAsk{answers: []string{"wrong", passphrase}}
	if _, _, err := LoadWith("testdata/ec384_explicit_enc.pem", f.ask); err != nil {
		t.Fatal(err)
	}
	if len(f.prompts) != 2 {
		t.Errorf("prompts %q", f.prompts)
	}
}

// Only the parameters of the named NIST curves are accepted.
func TestExplicitCurveUnknown(t *testing.T) {
	_, _, err := LoadWith("testdata/ec_k256_explicit.pem", (&fakeAsk{}).ask)
	if err == nil || !strings.Contains(err.Error(), "unknown elliptic curve") {
		t.Fatalf("err %v", err)
	}
}

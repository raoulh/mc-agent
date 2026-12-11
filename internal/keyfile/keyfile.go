// Package keyfile reads unencrypted SSH private key files and exports keys
// back to PEM.
package keyfile

import (
	"bytes"
	"crypto/dsa" //nolint:staticcheck // DSA keys must still be importable and exportable
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/raoulh/mc-agent/internal/store"
)

const opensshMagic = "openssh-key-v1\x00"

// dsaKeyFormat is the OpenSSL "DSA PRIVATE KEY" ASN.1 layout.
type dsaKeyFormat struct {
	Version       int
	P, Q, G, Y, X *big.Int
}

// Parse decodes a private key file. The comment comes from the OpenSSH
// container, or from pubData (the matching .pub file, may be nil) otherwise.
// A passphrase-protected key is decrypted with a passphrase read from the
// terminal.
func Parse(data, pubData []byte) (priv any, comment string, err error) {
	return ParseWith("", data, pubData, terminalAsk)
}

// ParseWith is Parse with the passphrase source given. name only labels the
// prompt; an empty name falls back to the comment of pubData.
func ParseWith(name string, data, pubData []byte, ask AskFunc) (priv any, comment string, err error) {
	block, _ := pem.Decode(data)
	if block != nil && block.Type == "OPENSSH PRIVATE KEY" {
		// x/crypto only says "unhandled key type" for these.
		if typ := opensshKeyType(block.Bytes); store.IsSecurityKey(typ) {
			return nil, "", fmt.Errorf("%s: %w", typ, store.ErrSecurityKey)
		}
	}
	label := name
	if label == "" {
		if label = pubComment(pubData); label == "" {
			label = "key"
		}
	}
	switch {
	case block != nil && block.Type == "DSA PRIVATE KEY":
		priv, err = parseDSAPEM(block, label, ask)
	case block != nil && block.Type == "EC PRIVATE KEY":
		priv, err = parseECPEM(block, label, ask)
	default:
		priv, err = ssh.ParseRawPrivateKey(data)
		var missing *ssh.PassphraseMissingError
		if errors.As(err, &missing) {
			priv, err = withPassphrase(label, ask, func(pass []byte) (any, error) {
				return ssh.ParseRawPrivateKeyWithPassphrase(data, pass)
			})
		}
	}
	if err != nil {
		return nil, "", err
	}
	// The comment of an encrypted container is itself encrypted: only the
	// .pub file can give it.
	if block != nil && block.Type == "OPENSSH PRIVATE KEY" {
		comment = opensshComment(block.Bytes)
	}
	if comment == "" {
		comment = pubComment(pubData)
	}
	return priv, comment, nil
}

// Load reads path and, for the comment, path+".pub" when it exists.
func Load(path string) (priv any, comment string, err error) {
	return LoadWith(path, terminalAsk)
}

// LoadWith is Load with the passphrase source given.
func LoadWith(path string, ask AskFunc) (priv any, comment string, err error) {
	data, err := os.ReadFile(path) //nolint:gosec // the user names the key file to import
	if err != nil {
		return nil, "", err
	}
	pubData, _ := os.ReadFile(path + ".pub") //nolint:gosec // same file, .pub suffix
	return ParseWith(path, data, pubData, ask)
}

func parseDSAPEM(block *pem.Block, label string, ask AskFunc) (*dsa.PrivateKey, error) {
	if !x509.IsEncryptedPEMBlock(block) { //nolint:staticcheck // the legacy PEM encryption is what old DSA key files use
		return parseDSA(block.Bytes)
	}
	k, err := withPassphrase(label, ask, func(pass []byte) (any, error) {
		der, err := x509.DecryptPEMBlock(block, pass) //nolint:staticcheck // same legacy PEM encryption
		if err != nil {
			return nil, err
		}
		k, err := parseDSA(der)
		if err != nil {
			// DecryptPEMBlock cannot always tell a wrong passphrase from noise.
			return nil, x509.IncorrectPasswordError
		}
		return k, nil
	})
	if err != nil {
		return nil, err
	}
	return k.(*dsa.PrivateKey), nil
}

func parseDSA(der []byte) (*dsa.PrivateKey, error) {
	var k dsaKeyFormat
	rest, err := asn1.Unmarshal(der, &k)
	if err != nil {
		return nil, fmt.Errorf("parse DSA private key: %w", err)
	}
	if len(rest) > 0 || k.Version != 0 || k.P == nil || k.Q == nil || k.G == nil || k.Y == nil || k.X == nil {
		return nil, errors.New("parse DSA private key: invalid encoding")
	}
	if k.X.Sign() <= 0 || k.X.Cmp(k.Q) >= 0 || new(big.Int).Exp(k.G, k.X, k.P).Cmp(k.Y) != 0 {
		return nil, errors.New("parse DSA private key: inconsistent key")
	}
	return &dsa.PrivateKey{
		PublicKey: dsa.PublicKey{Parameters: dsa.Parameters{P: k.P, Q: k.Q, G: k.G}, Y: k.Y},
		X:         k.X,
	}, nil
}

// Number of string/mpint fields before the comment in the private section of
// an OpenSSH key, per key type.
var privateFields = map[string]int{
	ssh.KeyAlgoRSA:            6,
	ssh.InsecureKeyAlgoDSA:    5, //nolint:staticcheck // DSA key files are still read
	ssh.KeyAlgoECDSA256:       3,
	ssh.KeyAlgoECDSA384:       3,
	ssh.KeyAlgoECDSA521:       3,
	ssh.KeyAlgoED25519:        2,
	ssh.KeyAlgoMLDSA44Ed25519: 2,
}

type opensshContainer struct {
	CipherName   string
	KdfName      string
	KdfOpts      string
	NumKeys      uint32
	PubKey       []byte
	PrivKeyBlock []byte
	Rest         []byte `ssh:"rest"`
}

func parseContainer(b []byte) (opensshContainer, bool) {
	var w opensshContainer
	rest, ok := bytes.CutPrefix(b, []byte(opensshMagic))
	if !ok {
		return w, false
	}
	return w, ssh.Unmarshal(rest, &w) == nil
}

// opensshKeyType reads the key type from the public key of the container,
// which is not encrypted.
func opensshKeyType(b []byte) string {
	w, ok := parseContainer(b)
	if !ok {
		return ""
	}
	typ, _, ok := readString(w.PubKey)
	if !ok {
		return ""
	}
	return string(typ)
}

func opensshComment(b []byte) string {
	w, ok := parseContainer(b)
	if !ok || w.CipherName != "none" {
		return ""
	}
	var pk struct {
		Check1  uint32
		Check2  uint32
		Keytype string
		Rest    []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(w.PrivKeyBlock, &pk); err != nil {
		return ""
	}
	n, ok := privateFields[pk.Keytype]
	if !ok {
		return ""
	}
	p := pk.Rest
	for range n {
		var ok bool
		if _, p, ok = readString(p); !ok {
			return ""
		}
	}
	c, _, ok := readString(p)
	if !ok {
		return ""
	}
	return string(c)
}

func readString(b []byte) (s, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	if uint64(n) > uint64(len(b)-4) { //nolint:gosec // len(b) >= 4 is checked above
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// pubComment returns everything after the key type and data of a .pub line.
func pubComment(data []byte) string {
	line, _, _ := strings.Cut(string(data), "\n")
	line = strings.TrimRight(line, "\r")
	fields := strings.SplitN(line, " ", 3)
	if len(fields) < 3 {
		return ""
	}
	return fields[2]
}

// PEM exports a private key in the layout earlier versions printed, or in the
// OpenSSH format for key types they did not know.
func PEM(priv any, comment string) (*pem.Block, error) {
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		return &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}, nil
	case *dsa.PrivateKey:
		b, err := asn1.Marshal(dsaKeyFormat{P: k.P, Q: k.Q, G: k.G, Y: k.Y, X: k.X})
		if err != nil {
			return nil, err
		}
		return &pem.Block{Type: "DSA PRIVATE KEY", Bytes: b}, nil
	case *ecdsa.PrivateKey:
		b, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return nil, err
		}
		return &pem.Block{Type: "EC PRIVATE KEY", Bytes: b}, nil
	case ed25519.PrivateKey:
		return ed25519PEM(k, comment)
	case *ed25519.PrivateKey:
		if k == nil {
			return nil, errors.New("nil ed25519 key")
		}
		return ed25519PEM(*k, comment)
	case *ssh.CompositePrivateKey:
		if k == nil {
			return nil, errors.New("nil composite key")
		}
		return ssh.MarshalPrivateKey(k, comment)
	}
	return nil, fmt.Errorf("unsupported key type %T", priv)
}

// ed25519PEM keeps the fixed check ints and the raw 32-byte public key in the
// container header of earlier versions, so the output stays identical.
func ed25519PEM(k ed25519.PrivateKey, comment string) (*pem.Block, error) {
	if len(k) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("ed25519 private key is %d bytes, want %d", len(k), ed25519.PrivateKeySize)
	}
	pub := k.Public().(ed25519.PublicKey)
	edkey := struct {
		Check1  uint32
		Check2  uint32
		Keytype string
		Pub     []byte
		Priv    []byte
		Comment string
		Pad     []byte `ssh:"rest"`
	}{
		Check1:  324328077,
		Check2:  324328077,
		Keytype: ssh.KeyAlgoED25519,
		Pub:     pub,
		Priv:    k,
		Comment: comment,
	}
	for i := 1; len(ssh.Marshal(edkey))%8 != 0; i++ {
		edkey.Pad = append(edkey.Pad, byte(i))
	}
	w := struct {
		CipherName   string
		KdfName      string
		KdfOpts      string
		NumKeys      uint32
		PubKey       []byte
		PrivKeyBlock []byte
	}{
		CipherName:   "none",
		KdfName:      "none",
		NumKeys:      1,
		PubKey:       pub,
		PrivKeyBlock: ssh.Marshal(edkey),
	}
	return &pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: append([]byte(opensshMagic), ssh.Marshal(w)...)}, nil
}

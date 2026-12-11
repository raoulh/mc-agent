package store

import (
	"crypto/dsa" //nolint:staticcheck // keys already stored on devices may be DSA
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Blobs use the layout of the agent ADD_IDENTITY message (RFC draft-miller-ssh-agent).
type rsaKeyMsg struct {
	Type        string `sshtype:"17|25"`
	N           *big.Int
	E           *big.Int
	D           *big.Int
	Iqmp        *big.Int
	P           *big.Int
	Q           *big.Int
	Comments    string
	Constraints []byte `ssh:"rest"`
}

type dsaKeyMsg struct {
	Type        string `sshtype:"17|25"`
	P           *big.Int
	Q           *big.Int
	G           *big.Int
	Y           *big.Int
	X           *big.Int
	Comments    string
	Constraints []byte `ssh:"rest"`
}

type ecdsaKeyMsg struct {
	Type        string `sshtype:"17|25"`
	Curve       string
	KeyBytes    []byte
	D           *big.Int
	Comments    string
	Constraints []byte `ssh:"rest"`
}

type ed25519KeyMsg struct {
	Type        string `sshtype:"17|25"`
	Pub         []byte
	Priv        []byte
	Comments    string
	Constraints []byte `ssh:"rest"`
}

type rsaCertMsg struct {
	Type        string `sshtype:"17|25"`
	CertBytes   []byte
	D           *big.Int
	Iqmp        *big.Int
	P           *big.Int
	Q           *big.Int
	Comments    string
	Constraints []byte `ssh:"rest"`
}

type ecdsaCertMsg struct {
	Type        string `sshtype:"17|25"`
	CertBytes   []byte
	D           *big.Int
	Comments    string
	Constraints []byte `ssh:"rest"`
}

type ed25519CertMsg struct {
	Type        string `sshtype:"17|25"`
	CertBytes   []byte
	Pub         []byte
	Priv        []byte
	Comments    string
	Constraints []byte `ssh:"rest"`
}

// Entry is one key of the device node. Raw is kept so that an entry is
// written back exactly as it was read, including types this version cannot use.
type Entry struct {
	Raw  []byte
	Type string
	// Key is nil when the blob could not be parsed; Err then says why.
	Key *agent.AddedKey
	Err error
}

// ParseEntry parses one blob. It never fails: an unusable blob gives an
// entry with a nil Key, which must still be preserved on write.
func ParseEntry(raw []byte) Entry {
	e := Entry{Raw: raw}
	var head struct {
		Type string `sshtype:"17|25"`
		Rest []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(raw, &head); err != nil {
		e.Err = fmt.Errorf("malformed key blob: %w", err)
		return e
	}
	e.Type = head.Type
	e.Key, e.Err = parseBlob(head.Type, raw)
	if e.Err != nil {
		e.Key = nil
		e.Err = fmt.Errorf("key type %q: %w", head.Type, e.Err)
	}
	return e
}

func parseBlob(typ string, raw []byte) (*agent.AddedKey, error) {
	switch typ {
	case ssh.KeyAlgoRSA:
		var k rsaKeyMsg
		if err := ssh.Unmarshal(raw, &k); err != nil {
			return nil, err
		}
		priv, err := newRSA(k.N, k.E, k.D, k.P, k.Q)
		if err != nil {
			return nil, err
		}
		return &agent.AddedKey{PrivateKey: priv, Comment: k.Comments}, nil
	case ssh.InsecureKeyAlgoDSA:
		var k dsaKeyMsg
		if err := ssh.Unmarshal(raw, &k); err != nil {
			return nil, err
		}
		priv := &dsa.PrivateKey{
			PublicKey: dsa.PublicKey{Parameters: dsa.Parameters{P: k.P, Q: k.Q, G: k.G}, Y: k.Y},
			X:         k.X,
		}
		return &agent.AddedKey{PrivateKey: priv, Comment: k.Comments}, nil
	case ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		var k ecdsaKeyMsg
		if err := ssh.Unmarshal(raw, &k); err != nil {
			return nil, err
		}
		priv, err := newECDSA(k.Curve, k.KeyBytes, k.D)
		if err != nil {
			return nil, err
		}
		return &agent.AddedKey{PrivateKey: priv, Comment: k.Comments}, nil
	case ssh.KeyAlgoED25519:
		var k ed25519KeyMsg
		if err := ssh.Unmarshal(raw, &k); err != nil {
			return nil, err
		}
		priv, err := newEd25519(k.Priv)
		if err != nil {
			return nil, err
		}
		return &agent.AddedKey{PrivateKey: priv, Comment: k.Comments}, nil
	case ssh.CertAlgoRSAv01:
		var k rsaCertMsg
		if err := ssh.Unmarshal(raw, &k); err != nil {
			return nil, err
		}
		cert, err := parseCert(k.CertBytes)
		if err != nil {
			return nil, err
		}
		var pub struct {
			Name string
			E    *big.Int
			N    *big.Int
		}
		if err := ssh.Unmarshal(cert.Key.Marshal(), &pub); err != nil {
			return nil, err
		}
		priv, err := newRSA(pub.N, pub.E, k.D, k.P, k.Q)
		if err != nil {
			return nil, err
		}
		return &agent.AddedKey{PrivateKey: priv, Certificate: cert, Comment: k.Comments}, nil
	case ssh.CertAlgoECDSA256v01, ssh.CertAlgoECDSA384v01, ssh.CertAlgoECDSA521v01:
		var k ecdsaCertMsg
		if err := ssh.Unmarshal(raw, &k); err != nil {
			return nil, err
		}
		cert, err := parseCert(k.CertBytes)
		if err != nil {
			return nil, err
		}
		var pub struct {
			Name string
			ID   string
			Key  []byte
		}
		if err := ssh.Unmarshal(cert.Key.Marshal(), &pub); err != nil {
			return nil, err
		}
		priv, err := newECDSA(pub.ID, pub.Key, k.D)
		if err != nil {
			return nil, err
		}
		return &agent.AddedKey{PrivateKey: priv, Certificate: cert, Comment: k.Comments}, nil
	case ssh.CertAlgoED25519v01:
		var k ed25519CertMsg
		if err := ssh.Unmarshal(raw, &k); err != nil {
			return nil, err
		}
		cert, err := parseCert(k.CertBytes)
		if err != nil {
			return nil, err
		}
		priv, err := newEd25519(k.Priv)
		if err != nil {
			return nil, err
		}
		return &agent.AddedKey{PrivateKey: priv, Certificate: cert, Comment: k.Comments}, nil
	default:
		return nil, errors.New("unsupported key type")
	}
}

func parseCert(b []byte) (*ssh.Certificate, error) {
	pub, err := ssh.ParsePublicKey(b)
	if err != nil {
		return nil, err
	}
	cert, ok := pub.(*ssh.Certificate)
	if !ok {
		return nil, errors.New("not a certificate")
	}
	return cert, nil
}

func newRSA(n, e, d, p, q *big.Int) (*rsa.PrivateKey, error) {
	if e.BitLen() > 30 {
		return nil, errors.New("RSA public exponent too large")
	}
	priv := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{N: n, E: int(e.Int64())},
		D:         d,
		Primes:    []*big.Int{p, q},
	}
	if err := priv.Validate(); err != nil {
		return nil, err
	}
	priv.Precompute()
	return priv, nil
}

func curveByName(name string) (elliptic.Curve, error) {
	switch name {
	case "nistp256":
		return elliptic.P256(), nil
	case "nistp384":
		return elliptic.P384(), nil
	case "nistp521":
		return elliptic.P521(), nil
	}
	return nil, fmt.Errorf("unknown curve %q", name)
}

func newECDSA(curveName string, keyBytes []byte, d *big.Int) (*ecdsa.PrivateKey, error) {
	curve, err := curveByName(curveName)
	if err != nil {
		return nil, err
	}
	size := (curve.Params().BitSize + 7) / 8
	if d.Sign() <= 0 || d.BitLen() > size*8 {
		return nil, errors.New("invalid ECDSA private scalar")
	}
	priv, err := ecdsa.ParseRawPrivateKey(curve, d.FillBytes(make([]byte, size)))
	if err != nil {
		return nil, err
	}
	pub, err := priv.PublicKey.Bytes()
	if err != nil {
		return nil, err
	}
	if string(pub) != string(keyBytes) {
		return nil, errors.New("ECDSA public key does not match the private key")
	}
	return priv, nil
}

func newEd25519(b []byte) (ed25519.PrivateKey, error) {
	if len(b) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("ed25519 private key is %d bytes, want %d", len(b), ed25519.PrivateKeySize)
	}
	return ed25519.PrivateKey(b), nil
}

// MarshalKey builds the blob stored on the device for a private key, in the
// exact layout written by earlier versions.
func MarshalKey(priv any, comment string) ([]byte, error) {
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		if len(k.Primes) != 2 {
			return nil, fmt.Errorf("unsupported RSA key with %d primes", len(k.Primes))
		}
		k.Precompute()
		return ssh.Marshal(rsaKeyMsg{
			Type:     ssh.KeyAlgoRSA,
			N:        k.N,
			E:        big.NewInt(int64(k.E)),
			D:        k.D,
			Iqmp:     k.Precomputed.Qinv,
			P:        k.Primes[0],
			Q:        k.Primes[1],
			Comments: comment,
		}), nil
	case *dsa.PrivateKey:
		return ssh.Marshal(dsaKeyMsg{
			Type:     ssh.InsecureKeyAlgoDSA,
			P:        k.P,
			Q:        k.Q,
			G:        k.G,
			Y:        k.Y,
			X:        k.X,
			Comments: comment,
		}), nil
	case *ecdsa.PrivateKey:
		pub, err := k.PublicKey.Bytes()
		if err != nil {
			return nil, err
		}
		d, err := k.Bytes()
		if err != nil {
			return nil, err
		}
		nistID := fmt.Sprintf("nistp%d", k.Params().BitSize)
		return ssh.Marshal(ecdsaKeyMsg{
			Type:     "ecdsa-sha2-" + nistID,
			Curve:    nistID,
			KeyBytes: pub,
			D:        new(big.Int).SetBytes(d),
			Comments: comment,
		}), nil
	case ed25519.PrivateKey:
		return marshalEd25519(k, comment)
	case *ed25519.PrivateKey:
		if k == nil {
			return nil, errors.New("nil ed25519 key")
		}
		return marshalEd25519(*k, comment)
	}
	return nil, fmt.Errorf("unsupported key type %T", priv)
}

func marshalEd25519(k ed25519.PrivateKey, comment string) ([]byte, error) {
	if len(k) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("ed25519 private key is %d bytes, want %d", len(k), ed25519.PrivateKeySize)
	}
	return ssh.Marshal(ed25519KeyMsg{
		Type:     ssh.KeyAlgoED25519,
		Pub:      []byte(k[32:]),
		Priv:     []byte(k),
		Comments: comment,
	}), nil
}

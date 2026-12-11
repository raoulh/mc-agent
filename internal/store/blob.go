package store

import (
	"bytes"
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

// Composite keys use the layout of x/crypto ssh/agent and OpenSSH 10: the
// private part is the ML-DSA seed followed by the Ed25519 seed.
type compositeKeyMsg struct {
	Type        string `sshtype:"17|25"`
	Pub         []byte
	Priv        []byte
	Comments    string
	Constraints []byte `ssh:"rest"`
}

type compositeCertMsg struct {
	Type        string `sshtype:"17|25"`
	CertBytes   []byte
	Priv        []byte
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
	case keyAlgoDSA:
		var k dsaKeyMsg
		if err := ssh.Unmarshal(raw, &k); err != nil {
			return nil, err
		}
		priv, err := newDSA(k.P, k.Q, k.G, k.Y, k.X)
		if err != nil {
			return nil, err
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
		priv, err := newEd25519(k.Pub, k.Priv)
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
		if err := checkCert(k.Type, priv, cert); err != nil {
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
		if err := checkCert(k.Type, priv, cert); err != nil {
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
		priv, err := newEd25519(k.Pub, k.Priv)
		if err != nil {
			return nil, err
		}
		if err := checkCert(k.Type, priv, cert); err != nil {
			return nil, err
		}
		return &agent.AddedKey{PrivateKey: priv, Certificate: cert, Comment: k.Comments}, nil
	case ssh.KeyAlgoMLDSA44Ed25519:
		var k compositeKeyMsg
		if err := ssh.Unmarshal(raw, &k); err != nil {
			return nil, err
		}
		priv, err := ssh.NewCompositePrivateKey(k.Type, k.Priv)
		if err != nil {
			return nil, err
		}
		pub, err := compositePublicKey(priv)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(pub, k.Pub) {
			return nil, errors.New("composite public key does not match the private key")
		}
		return &agent.AddedKey{PrivateKey: priv, Comment: k.Comments}, nil
	case ssh.CertAlgoMLDSA44Ed25519:
		var k compositeCertMsg
		if err := ssh.Unmarshal(raw, &k); err != nil {
			return nil, err
		}
		cert, err := parseCert(k.CertBytes)
		if err != nil {
			return nil, err
		}
		priv, err := ssh.NewCompositePrivateKey(cert.Key.Type(), k.Priv)
		if err != nil {
			return nil, err
		}
		if err := checkCert(k.Type, priv, cert); err != nil {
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

// checkCert ties a stored certificate to the blob type and to its private key,
// so that a blob cannot pair a certificate with someone else's key.
func checkCert(typ string, priv any, cert *ssh.Certificate) error {
	if cert.Type() != typ {
		return errors.New("certificate type does not match the key type")
	}
	return checkCertKey(priv, cert)
}

func checkCertKey(priv any, cert *ssh.Certificate) error {
	pub, err := PublicKey(priv)
	if err != nil {
		return err
	}
	if !bytes.Equal(pub.Marshal(), cert.Key.Marshal()) {
		return errors.New("certificate does not match the private key")
	}
	return nil
}

// compositePublicKey returns the key bytes of the public key, without the
// algorithm name, as carried in the Pub field of compositeKeyMsg.
func compositePublicKey(k *ssh.CompositePrivateKey) ([]byte, error) {
	pub, err := ssh.NewPublicKey(k.Public())
	if err != nil {
		return nil, err
	}
	var w struct {
		Name     string
		KeyBytes []byte
	}
	if err := ssh.Unmarshal(pub.Marshal(), &w); err != nil {
		return nil, err
	}
	return w.KeyBytes, nil
}

// maxRSABits and maxDSABits bound the work a crafted blob can cause at load.
const (
	maxRSABits = 16384
	maxDSABits = 3072
)

func newRSA(n, e, d, p, q *big.Int) (*rsa.PrivateKey, error) {
	if n.BitLen() > maxRSABits {
		return nil, fmt.Errorf("RSA modulus of %d bits, maximum is %d", n.BitLen(), maxRSABits)
	}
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

// newEd25519 rejects a key whose public half was not derived from its seed:
// signing with a mismatched half leaks the private scalar.
func newEd25519(pub, b []byte) (ed25519.PrivateKey, error) {
	if len(b) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("ed25519 private key is %d bytes, want %d", len(b), ed25519.PrivateKeySize)
	}
	if !bytes.Equal(ed25519.NewKeyFromSeed(b[:ed25519.SeedSize]), b) {
		return nil, errors.New("ed25519 public key does not match the private seed")
	}
	if !bytes.Equal(pub, b[ed25519.SeedSize:]) {
		return nil, errors.New("ed25519 public key field does not match the private key")
	}
	return ed25519.PrivateKey(b), nil
}

func newDSA(p, q, g, y, x *big.Int) (*dsa.PrivateKey, error) {
	one := big.NewInt(1)
	switch {
	case p.Sign() <= 0 || p.BitLen() > maxDSABits || p.Bit(0) == 0:
		return nil, errors.New("invalid DSA modulus")
	case q.BitLen() != 160 && q.BitLen() != 224 && q.BitLen() != 256:
		return nil, errors.New("invalid DSA subgroup order")
	case q.Cmp(p) >= 0 || new(big.Int).Mod(new(big.Int).Sub(p, one), q).Sign() != 0:
		return nil, errors.New("invalid DSA subgroup order")
	case g.Cmp(one) <= 0 || g.Cmp(p) >= 0 || new(big.Int).Exp(g, q, p).Cmp(one) != 0:
		return nil, errors.New("invalid DSA generator")
	case x.Sign() <= 0 || x.Cmp(q) >= 0:
		return nil, errors.New("invalid DSA private key")
	case new(big.Int).Exp(g, x, p).Cmp(y) != 0:
		return nil, errors.New("DSA public key does not match the private key")
	}
	return &dsa.PrivateKey{
		PublicKey: dsa.PublicKey{Parameters: dsa.Parameters{P: p, Q: q, G: g}, Y: y},
		X:         x,
	}, nil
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
			Type:     keyAlgoDSA,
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
	case *ssh.CompositePrivateKey:
		if k == nil {
			return nil, errors.New("nil composite key")
		}
		pub, err := compositePublicKey(k)
		if err != nil {
			return nil, err
		}
		return ssh.Marshal(compositeKeyMsg{
			Type:     k.Algorithm(),
			Pub:      pub,
			Priv:     k.Bytes(),
			Comments: comment,
		}), nil
	}
	return nil, fmt.Errorf("unsupported key type %T", priv)
}

// MarshalAddedKey is MarshalKey for a key received by the agent. A
// certificate is stored with its key, in the layout x/crypto ssh/agent sends
// it, so that the blob can be loaded back as it was added.
func MarshalAddedKey(k agent.AddedKey) ([]byte, error) {
	cert := k.Certificate
	if cert == nil {
		return MarshalKey(k.PrivateKey, k.Comment)
	}
	if err := checkCertKey(k.PrivateKey, cert); err != nil {
		return nil, err
	}
	certBytes := cert.Marshal()
	switch priv := k.PrivateKey.(type) {
	case *rsa.PrivateKey:
		if len(priv.Primes) != 2 {
			return nil, fmt.Errorf("unsupported RSA key with %d primes", len(priv.Primes))
		}
		priv.Precompute()
		return ssh.Marshal(rsaCertMsg{
			Type:      cert.Type(),
			CertBytes: certBytes,
			D:         priv.D,
			Iqmp:      priv.Precomputed.Qinv,
			P:         priv.Primes[0],
			Q:         priv.Primes[1],
			Comments:  k.Comment,
		}), nil
	case *ecdsa.PrivateKey:
		d, err := priv.Bytes()
		if err != nil {
			return nil, err
		}
		return ssh.Marshal(ecdsaCertMsg{
			Type:      cert.Type(),
			CertBytes: certBytes,
			D:         new(big.Int).SetBytes(d),
			Comments:  k.Comment,
		}), nil
	case ed25519.PrivateKey:
		return marshalEd25519Cert(cert, priv, k.Comment)
	case *ed25519.PrivateKey:
		if priv == nil {
			return nil, errors.New("nil ed25519 key")
		}
		return marshalEd25519Cert(cert, *priv, k.Comment)
	case *ssh.CompositePrivateKey:
		if priv == nil {
			return nil, errors.New("nil composite key")
		}
		return ssh.Marshal(compositeCertMsg{
			Type:      cert.Type(),
			CertBytes: certBytes,
			Priv:      priv.Bytes(),
			Comments:  k.Comment,
		}), nil
	}
	// DSA certificates cannot be read back, so dropping the certificate
	// silently would hide that the key is stored without it.
	return nil, fmt.Errorf("certificates are not supported for %T keys", k.PrivateKey)
}

func marshalEd25519Cert(cert *ssh.Certificate, k ed25519.PrivateKey, comment string) ([]byte, error) {
	if len(k) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("ed25519 private key is %d bytes, want %d", len(k), ed25519.PrivateKeySize)
	}
	return ssh.Marshal(ed25519CertMsg{
		Type:      cert.Type(),
		CertBytes: cert.Marshal(),
		Pub:       []byte(k[32:]),
		Priv:      []byte(k),
		Comments:  comment,
	}), nil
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

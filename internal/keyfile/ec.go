package keyfile

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
)

func parseECPEM(block *pem.Block, label string, ask AskFunc) (*ecdsa.PrivateKey, error) {
	if !x509.IsEncryptedPEMBlock(block) { //nolint:staticcheck // ssh-keygen -m PEM still writes this legacy encryption
		return parseEC(block.Bytes)
	}
	k, err := withPassphrase(label, ask, func(pass []byte) (any, error) {
		der, err := x509.DecryptPEMBlock(block, pass) //nolint:staticcheck // same legacy PEM encryption
		if err != nil {
			return nil, err
		}
		k, err := parseEC(der)
		if err != nil {
			// DecryptPEMBlock cannot always tell a wrong passphrase from noise.
			return nil, x509.IncorrectPasswordError
		}
		return k, nil
	})
	if err != nil {
		return nil, err
	}
	return k.(*ecdsa.PrivateKey), nil
}

// parseEC also reads keys that spell their curve out instead of naming it,
// as the LibreSSL-based ssh-keygen of macOS writes them: x509 only reads
// named curves.
func parseEC(der []byte) (*ecdsa.PrivateKey, error) {
	k, err := x509.ParseECPrivateKey(der)
	if err == nil {
		return k, nil
	}
	named, ok := withNamedCurve(der)
	if !ok {
		return nil, err
	}
	return x509.ParseECPrivateKey(named)
}

// SEC 1 ECPrivateKey, with its parameters left raw or as a curve name.
// encoding/asn1 ignores tag options on a RawValue: Params is whatever
// element comes third, checked by the caller to be the [0] parameters.
type ecKeyRaw struct {
	Version    int
	PrivateKey []byte
	Params     asn1.RawValue
	PublicKey  asn1.BitString `asn1:"optional,explicit,tag:1"`
}

type ecKeyNamed struct {
	Version    int
	PrivateKey []byte
	Curve      asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
	PublicKey  asn1.BitString        `asn1:"optional,explicit,tag:1"`
}

// SEC 1 SpecifiedECDomain over a prime field.
type ecDomain struct {
	Version int
	Field   struct {
		Type  asn1.ObjectIdentifier
		Prime *big.Int
	}
	Curve struct {
		A, B []byte
		Seed asn1.BitString `asn1:"optional"`
	}
	Base     []byte
	Order    *big.Int
	Cofactor *big.Int `asn1:"optional"`
}

var (
	oidPrimeField = asn1.ObjectIdentifier{1, 2, 840, 10045, 1, 1}
	namedCurves   = []struct {
		curve elliptic.Curve
		oid   asn1.ObjectIdentifier
	}{
		{elliptic.P256(), asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}},
		{elliptic.P384(), asn1.ObjectIdentifier{1, 3, 132, 0, 34}},
		{elliptic.P521(), asn1.ObjectIdentifier{1, 3, 132, 0, 35}},
	}
)

// withNamedCurve rewrites a key with explicit parameters to name its curve,
// when the parameters are exactly those of P-256, P-384 or P-521.
func withNamedCurve(der []byte) ([]byte, bool) {
	var k ecKeyRaw
	if rest, err := asn1.Unmarshal(der, &k); err != nil || len(rest) > 0 ||
		k.Params.Class != asn1.ClassContextSpecific || k.Params.Tag != 0 {
		return nil, false
	}
	var d ecDomain
	if rest, err := asn1.Unmarshal(k.Params.Bytes, &d); err != nil || len(rest) > 0 ||
		!d.Field.Type.Equal(oidPrimeField) || d.Field.Prime == nil || d.Order == nil {
		return nil, false
	}
	for _, c := range namedCurves {
		if !sameCurve(c.curve.Params(), &d) {
			continue
		}
		named, err := asn1.Marshal(ecKeyNamed{Version: k.Version, PrivateKey: k.PrivateKey, Curve: c.oid, PublicKey: k.PublicKey})
		return named, err == nil
	}
	return nil, false
}

func sameCurve(p *elliptic.CurveParams, d *ecDomain) bool {
	if d.Field.Prime.Cmp(p.P) != 0 || d.Order.Cmp(p.N) != 0 ||
		new(big.Int).SetBytes(d.Curve.B).Cmp(p.B) != 0 ||
		new(big.Int).SetBytes(d.Curve.A).Cmp(new(big.Int).Sub(p.P, big.NewInt(3))) != 0 {
		return false
	}
	size := (p.BitSize + 7) / 8
	x, y := p.Gx.FillBytes(make([]byte, size)), p.Gy.FillBytes(make([]byte, size))
	uncompressed := append(append([]byte{4}, x...), y...)
	prefix := byte(2)
	if p.Gy.Bit(0) == 1 {
		prefix = 3
	}
	compressed := append([]byte{prefix}, x...)
	return bytes.Equal(d.Base, uncompressed) || bytes.Equal(d.Base, compressed)
}

package store

import (
	"crypto"
	"crypto/dsa" //nolint:staticcheck // keys already stored on devices may be DSA
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const keyAlgoDSA = ssh.InsecureKeyAlgoDSA //nolint:staticcheck // keys already stored on devices may be DSA

// dsaPublicKey stands in for the ssh-dss public key that x/crypto no longer
// provides; it only serves display and fingerprints.
type dsaPublicKey struct{ k *dsa.PublicKey }

func (p dsaPublicKey) Type() string { return keyAlgoDSA }

func (p dsaPublicKey) Marshal() []byte {
	return ssh.Marshal(struct {
		Name       string
		P, Q, G, Y *big.Int
	}{keyAlgoDSA, p.k.P, p.k.Q, p.k.G, p.k.Y})
}

func (p dsaPublicKey) Verify([]byte, *ssh.Signature) error {
	return errors.New("ssh-dss signatures are not supported")
}

// PublicKey returns the SSH public key of a private key, DSA included.
func PublicKey(priv any) (ssh.PublicKey, error) {
	if k, ok := priv.(*dsa.PrivateKey); ok {
		return dsaPublicKey{&k.PublicKey}, nil
	}
	s, ok := priv.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("unsupported key type %T", priv)
	}
	return ssh.NewPublicKey(s.Public())
}

// AgentKey returns the public part of a key as the agent lists it.
func AgentKey(k *agent.AddedKey) (*agent.Key, error) {
	pub, err := PublicKey(k.PrivateKey)
	if err != nil {
		return nil, err
	}
	return &agent.Key{Format: pub.Type(), Blob: pub.Marshal(), Comment: k.Comment}, nil
}

// Fingerprint returns the OpenSSH SHA256 fingerprint of a public key.
func Fingerprint(k *agent.Key) string {
	sum := sha256.Sum256(k.Blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

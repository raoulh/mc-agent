package store

import (
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"
)

// ErrSecurityKey refuses FIDO keys: the key file only holds a handle, the
// private key never leaves the authenticator, so mc-agent could not sign.
var ErrSecurityKey = errors.New("FIDO security keys (sk-*) cannot be stored in the Mooltipass: " +
	"signing needs the FIDO authenticator that created the key; " +
	"use the Mooltipass's native FIDO2 support instead")

// PostQuantumWarning is shown when a post-quantum key is written to the device.
const PostQuantumWarning = "warning: a post-quantum key is now stored on the device; " +
	"older mc-agent versions cannot read the keys of this device anymore " +
	"(they stop at the first key type they do not know): update mc-agent everywhere you use this device"

// IsSecurityKey reports whether typ is an OpenSSH FIDO key type.
func IsSecurityKey(typ string) bool {
	return strings.HasPrefix(typ, "sk-")
}

// IsPostQuantum reports whether typ is a key type that earlier versions of
// mc-agent cannot read.
func IsPostQuantum(typ string) bool {
	return typ == ssh.KeyAlgoMLDSA44Ed25519 || typ == ssh.CertAlgoMLDSA44Ed25519
}

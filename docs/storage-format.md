# Storage format

How mc-agent keeps SSH keys on the Mooltipass, for contributors. The format is
shared with the original mc-agent and with Moolticute: it must stay readable by
every version already in use. The code is in `internal/store`.

## The Moolticute node

Moolticute stores SSH keys in one data node named `Moolticute SSH Keys`
(`store.Service`). mc-agent reads it with `get_data_node` and writes it with
`set_data_node`. The `node_data` field is:

```
base64( gob( McBinKeys ) )
```

- `McBinKeys` is `[][]byte`. `gob` writes the Go type name on the wire, so the type
  must keep the name `McBinKeys`.
- Each element is one key, in the layout of the agent protocol message
  `SSH2_AGENTC_ADD_IDENTITY` (message type byte 17, or 25 for the constrained
  variant), encoded with the SSH wire format: `string` is a 4-byte length plus
  bytes, `mpint` is the SSH multiple-precision integer.
- The order of the list is the order shown by `mc-agent public` (numbers
  start at 0, counting only entries mc-agent can parse).

The type byte and the constraints are not part of the key. A blob read from the
device is kept byte for byte, see [Compatibility rules](#compatibility-rules).

## Blob layouts

All fields follow the type string. `Comments` is the key comment. Anything after
`Comments` is ignored when reading (constraints).

| Type                                   | Fields                                                              |
|----------------------------------------|---------------------------------------------------------------------|
| `ssh-rsa`                              | `N, E, D, Iqmp, P, Q, Comments`                                     |
| `ssh-dss`                              | `P, Q, G, Y, X, Comments`                                           |
| `ecdsa-sha2-nistp256/384/521`          | `Curve` (`nistp256`...), `KeyBytes` (uncompressed point), `D`, `Comments` |
| `ssh-ed25519`                          | `Pub` (32 bytes), `Priv` (64 bytes: seed then public key), `Comments` |
| `ssh-ed25519-cert-v01@openssh.com`     | `CertBytes, Pub, Priv, Comments`                                    |
| `ssh-rsa-cert-v01@openssh.com`         | `CertBytes, D, Iqmp, P, Q, Comments`                                |
| `ecdsa-sha2-nistp*-cert-v01@openssh.com` | `CertBytes, D, Comments`                                          |
| `ssh-mldsa44-ed25519`                  | `Pub` (1344 bytes), `Priv` (64 bytes: ML-DSA seed then Ed25519 seed), `Comments` |
| `ssh-mldsa44-ed25519-cert-v01@openssh.com` | `CertBytes, Priv, Comments`                                     |

Rules enforced when reading:

- RSA keys have exactly two primes, and the public exponent is below 2^30.
- A composite public key must match its private part.
- A certificate must match its private key.
- DSA certificates are refused.

The message structs are in `internal/store/blob.go`. `MarshalKey` writes a plain
key, `MarshalAddedKey` writes a key together with its certificate when the agent
receives one.

## The empty list

`mc-agent delete --all` writes the gob of a nil `McBinKeys`, not an empty string.
The result is a 28-byte payload, so Moolticute's "node_data is empty" check does
not trigger and the node is accepted:

```
Fn8CAQEJTWNCaW5LZXlzAf+AAAEKAAAE/4AAAA==
```

This is the content of `internal/store/testdata/legacy/node_data/empty.b64`
(sha256 `67b01e22302cc8f6d98a943c9a7499a77ae5d8a4bc87fb6fcc9624b7cc2ac7a2`). Do not
send an empty `node_data`.

## Size limit

Moolticute rejects a node larger than `MP_MAX_SSH_SIZE`, 50 KiB
(`store.MaxNodeSize = 50*1024`), checked on the decoded `node_data`. mc-agent
measures the gob payload and refuses to write more, with an error that gives the
number of keys and the size. A classic key takes a few hundred bytes to about
3 KiB (RSA 4096); a post-quantum key takes about 1.5 KiB.

## Compatibility rules

The format is read by older versions of mc-agent and written by newer ones. To
keep it safe:

- **Keep the raw blob.** `store.Entry.Raw` holds the bytes read from the device,
  and `store.Save` writes those bytes back. Parsing a key and encoding it again
  could change the bytes, and would fail on a field this version does not know.
- **Keep unknown types.** A blob whose type or fields cannot be used becomes an
  entry with a nil `Key` and an `Err`. It is not shown as a key, it is not
  numbered, and it is written back in place by every `add` and `delete N`.
  `ParseEntry` never fails for this reason.
- **Never lose the existing keys.** Every write loads the current entries first
  and writes them with the change.
- **Legacy fixtures are frozen.** `internal/store/testdata/legacy` holds the blobs,
  the `node_data` and the command outputs produced by the original code (commit
  `30e78a7`). They define what is already stored on users' devices. Never
  regenerate them with the current code; `MANIFEST.md` there gives the exact
  procedure and says why. A test that fails against them is a bug in the new code.
- **Private key export stays the same.** `mc-agent private` prints the PEM layouts
  of earlier versions (`RSA PRIVATE KEY`, `EC PRIVATE KEY`, `DSA PRIVATE KEY`, and
  `OPENSSH PRIVATE KEY` for ed25519), so scripts that parse it keep working.
  Newer key types use the OpenSSH format.

## The write rule

Moolticute cannot tell "no key stored" from "the device refused the read". Both
come back as a failure, with different texts per model (the classic Mini says
"failed to select context on device", the BLE says "reading data failed or no
data"). Treating a failure as an empty list and writing would erase all the keys
of a user.

mc-agent writes only when it has read the node, or proved that it does not exist.
When the answer is ambiguous it refuses, unless the user asked for it
explicitly (`--init`, or the confirmation of `mc-agent add`). The user-facing
side is in [mc-agent.md](mc-agent.md#first-key-and-data-safety).

### Proving that the node is missing

Only the Mooltipass Mini BLE can prove it. After a failed `get_data_node`, mc-agent
takes the node as missing only if all of these hold, within the probe deadline
(10 seconds):

- the device stays `Unlocked` and out of memory management mode;
- `data_node_exists` answers `exists: false`;
- two `list_files_cache` requests, at least 1 second apart, both get a
  `files_cache_list` with `sync: true`, the same set of names, and no name equal
  to the service (compared without case: Moolticute stores it in lower case).
  Two empty lists count, which is the case of a device that never held a file.

`data_node_exists` alone is not enough: while Moolticute fetches the file list
from the device (after a connection, or after a change of card), it answers
from a list that is empty or partial, and it still says `sync: true`. The fetch
clears the list, fills it, then pushes the full list to every client. So a
`files_cache_list` that mc-agent did not ask for marks the end of a fetch:
mc-agent restarts the comparison from it. A second request a second later
catches a fetch still running, because its list has grown in between.

Everything else is ambiguous: no list (Moolticute does not answer while the
device is locked), `sync: false`, two different lists, the service in the list
while `data_node_exists` says no, or the deadline reached. The check adds about
one second, and only when the node looks missing.

Known limits: a fetch that waits behind other device jobs for more than a
second, or that fails half way, leaves the same partial list twice and is never
pushed. The probe then rests on `data_node_exists` alone: a device command
(`CHECK_DATA_FILE`) that also answers false when it fails, so a wrong answer
needs that failure on top of the stalled fetch. The classic Mini has no
reliable `data_node_exists`: a failed read is always ambiguous there.

## Adding a key type

For a new OpenSSH key type (for example a future `ssh-mldsa87-p384`):

1. Define the message struct in `internal/store/blob.go`, with the `sshtype:"17|25"`
   tag on `Type` and the fields in the order of the agent protocol (see the
   x/crypto `ssh/agent` package for the layout used by OpenSSH).
2. Add the type, and its certificate type, to the `parseBlob` switch.
3. Handle it in `MarshalKey` and `MarshalAddedKey`.
4. In `internal/store/types.go`, add it to `IsPostQuantum` if older versions of
   mc-agent cannot read it. They stop at the first unknown type, so the user
   must get the warning (`store.PostQuantumWarning`) when such a key is written.
5. Export it in `keyfile.PEM` (`internal/keyfile/keyfile.go`) and check that
   `keyfile.Parse` reads it.
6. Add fixtures and tests: a round trip through `MarshalKey`/`ParseEntry`, a blob
   produced by OpenSSH, a truncated blob (it must give an entry with a nil
   `Key`, not a panic), and a test that an unknown entry next to it is still
   written back unchanged. Leave `testdata/legacy` alone.
7. Update the key types table in [mc-agent.md](mc-agent.md#key-types) and this page.

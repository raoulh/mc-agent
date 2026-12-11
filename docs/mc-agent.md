# mc-agent

mc-agent is an SSH agent whose keys live on a Mooltipass. It asks the
Moolticute daemon for the keys when an SSH client needs them, keeps them in
memory for a while (15 minutes of inactivity by default, `-d`/`--duration`),
then forgets them.

- On Linux and macOS it listens on a unix socket, like `ssh-agent`.
- On Windows it emulates PuTTY's Pageant and serves the OpenSSH named pipe. See
  [windows.md](windows.md).

Contents: [Installation](#installation) | [Linux and macOS](#linux-and-macos) |
[Windows](#windows) | [Managing keys](#managing-keys) |
[First key and data safety](#first-key-and-data-safety) |
[Key types](#key-types) | [Exit codes](#exit-codes) |
[Troubleshooting](#troubleshooting)

## Installation

### Releases

Binaries are published on the
[GitHub releases page](https://github.com/raoulh/mc-agent/releases). The asset
names do not contain the version, so this URL always gives the latest release:

```
https://github.com/raoulh/mc-agent/releases/latest/download/<asset>
```

| Asset                        | Platform                         |
|------------------------------|----------------------------------|
| `mc-agent-linux-amd64`       | Linux, x86-64                    |
| `mc-agent-linux-arm64`       | Linux, ARM64                     |
| `mc-agent-macos-arm64`       | macOS, Apple Silicon             |
| `mc-agent-macos-amd64`       | macOS, Intel                     |
| `mc-agent-macos-universal`   | macOS, Intel and Apple Silicon   |
| `mc-agent-windows-amd64.exe` | Windows, x86-64                  |
| `mc-agent-windows-arm64.exe` | Windows, ARM64                   |

The macOS arm64 and universal builds run natively on Apple Silicon, without
Rosetta.

Linux or macOS example:

```sh
mkdir -p ~/.local/bin
curl -fsSL -o ~/.local/bin/mc-agent \
  https://github.com/raoulh/mc-agent/releases/latest/download/mc-agent-linux-amd64
chmod +x ~/.local/bin/mc-agent
mc-agent --version
```

Each release also has archives named `mc-agent_<version>_<os>_<arch>.tar.gz`
(`.zip` on Windows). They contain the binary, the license, the README, the docs,
`init/` and `contrib/`.

### Verify the download

Every release has a `checksums.txt` and a build provenance attestation for
each file it lists (the assets and the archives). Download the asset and
`checksums.txt` into the same directory, then check the integrity:

```sh
curl -fsSLO https://github.com/raoulh/mc-agent/releases/latest/download/checksums.txt
sha256sum --ignore-missing -c checksums.txt        # macOS: shasum -a 256 -c
```

`checksums.txt` is not attested itself: this step proves the download is intact,
not where it comes from. To check that the asset was built by the release
workflow of this repository, use the [GitHub CLI](https://cli.github.com/) on
the asset itself:

```sh
gh attestation verify mc-agent-linux-amd64 --repo raoulh/mc-agent
```

### With Go

Go 1.27 or later:

```sh
go install github.com/raoulh/mc-agent@latest
```

The binary lands in `$(go env GOPATH)/bin` (`~/go/bin` by default).

## Linux and macOS

### Start the agent

mc-agent works like `ssh-agent`: it forks in the background and prints the
commands that set `SSH_AUTH_SOCK` and `SSH_AGENT_PID`.

```sh
mkdir -p -m 700 "$XDG_RUNTIME_DIR"        # only needed if the directory does not exist
eval "$(mc-agent --address "$XDG_RUNTIME_DIR/moolticute-ssh-agent.socket" -s)"
ssh-add -l
```

The parent directory of `--address` must exist; mc-agent does not create it.
The path may contain spaces (the printed commands quote it), but not `'`, `!`,
a newline or another control character: mc-agent refuses it with exit code 2.
Without `--address`, mc-agent creates a private directory
`/tmp/moolticute-ssh-agent*` for its socket and removes it on exit.

If an agent already answers on the address, mc-agent reuses it and only prints
the variables, so the command is safe to run from every shell. A socket left by
a dead agent is replaced. A path that is not a socket, or a socket that is not
served by an agent, is an error and is never deleted.

mc-agent only reuses or replaces a socket that you own, served by a process of
your user. A symbolic link, a socket of another user or one served by another
user's process is an error (exit code 1), never reused nor deleted: another user
could otherwise set a socket that answers like an agent and receive your keys.
A stale socket of yours is replaced by one in mode 0600, whatever its mode. A
running agent whose socket lets other users connect (group or other write
permission, as older versions left it) is still reused, with a warning on
stderr: restart it (`mc-agent -k`, or stop its service) to get a 0600 socket.

Options:

| Option                 | Effect                                                                 |
|------------------------|------------------------------------------------------------------------|
| `-a, --address`        | Socket path to listen on.                                              |
| `-s`, `-c`             | Print Bourne shell (`-s`) or C shell (`-c`) commands. Default: C shell if `$SHELL` ends in `csh`, Bourne shell otherwise. |
| `-k`                   | Stop the agent designated by `SSH_AGENT_PID` (only if that process is mc-agent) and print the commands that unset the variables: `eval "$(mc-agent -k)"`. |
| `-n, --no-fork`        | Stay in the foreground, for systemd, launchd or Moolticute. Once the socket listens, it prints the environment in `ssh-agent` format on stdout. |
| `--log-file FILE`      | Append the warnings and errors of the background agent to `FILE` (created with mode 0600). |
| `--debug`              | Verbose logs. In fork mode they go to the terminal that started the agent. |
| `-d, --duration`       | How long keys stay in memory after the last request. Default `15m`.     |
| `-m, --moolticute_url` | Moolticute websocket. Default `ws://localhost:30035`.                  |
| `--version`            | Print the version.                                                     |

Security: the socket is created with mode 0600, so only your user can connect to
it; a directory created by mc-agent is 0700. The agent also checks the uid of
each client (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS) and closes the
connection of any user other than yours and root. Concurrent starts are
serialized with a lock on the parent directory, so two shells opening at once do
not start two agents; a start gives up with an error after waiting 5 seconds for
the lock. `--log-file` refuses a symbolic link, a file that is not a regular
file and a file of another user, and narrows the mode of an existing file to
0600. `-k` checks that the process is mc-agent before signalling it; on Linux
the check and the signal go through a pidfd, so a pid reused in between is
never hit. On SIGINT, SIGTERM and SIGHUP the agent removes its socket before
exiting.

### Start it from your shell profile

[`contrib/shell/mc-agent.sh`](../contrib/shell/mc-agent.sh) (bash, zsh) and
[`contrib/shell/mc-agent.fish`](../contrib/shell/mc-agent.fish) start the agent
if it is not running and export the variables. They need no environment file
and no `pgrep`, and leave nothing in `/tmp`: the socket has a fixed path, and
the check is "does an agent answer on this socket".

```sh
# ~/.bashrc or ~/.zshrc
. /path/to/mc-agent.sh
```

```fish
# fish: copy or link the file
cp mc-agent.fish ~/.config/fish/conf.d/
```

They do nothing if `mc-agent` is not in `PATH`. Two variables tune them; set
them before sourcing the script:

| Variable        | Meaning                                                                                       |
|-----------------|-----------------------------------------------------------------------------------------------|
| `MC_AGENT_SOCK` | Socket path. Default: `$XDG_RUNTIME_DIR/mc-agent.sock` (`~/.cache` if `XDG_RUNTIME_DIR` is unset) on Linux, `${TMPDIR:-~/Library/Caches}/mc-agent.sock` on macOS. |
| `MC_AGENT_ARGS` | Extra arguments for mc-agent, for example `-d 1h` or `--log-file ~/.mc-agent.log`.           |

### Start it at login

- **Linux (systemd)**: [`init/mc-agent.service`](../init/mc-agent.service) is a
  user unit that runs
  `mc-agent --no-fork --address=%t/moolticute-ssh-agent.socket`. Set
  `SSH_AUTH_SOCK=$XDG_RUNTIME_DIR/moolticute-ssh-agent.socket` in your session.
- **macOS (launchd)**: a LaunchAgent plist template; the socket is
  `~/Library/Caches/moolticute-ssh-agent.socket`. Graphical applications need
  `launchctl setenv SSH_AUTH_SOCK ...` to see it.

Installation steps, logs and the plist are in [../init/README.md](../init/README.md).

### Start it from Moolticute

In the SSH tab of Moolticute, enable **Autostart SSH Agent**. Moolticute runs
`mc-agent --no-fork` with the arguments you configure. The agent is then a
child of Moolticute, not of your shell, so give it a fixed `--address` and set
`SSH_AUTH_SOCK` to that path in your shell profile.

### Go back to the system ssh-agent

Unset the variables (`eval "$(mc-agent -k)"` if you started mc-agent from the
shell) and set `SSH_AUTH_SOCK` to the socket of the other agent.

## Windows

mc-agent answers two kinds of clients at the same time:

- **Pageant**: the hidden window that PuTTY, WinSCP, FileZilla and the other
  Pageant clients look for. If a Pageant is already running, mc-agent prints a
  message and exits instead of starting a second one.
- **OpenSSH named pipe**: `\\.\pipe\openssh-ssh-agent`, used by the OpenSSH
  client of Windows (`ssh.exe`, `ssh-add.exe`). It is on by default and only your
  user can connect to it.

| Option             | Effect                                                         |
|--------------------|----------------------------------------------------------------|
| `--no-pipe`        | Do not serve the named pipe; Pageant only.                     |
| `--pipe-name NAME` | Serve `\\.\pipe\NAME` instead of `openssh-ssh-agent`. `NAME` is a plain name or the full local pipe path. |

If the Windows `ssh-agent` service is running, it owns the default pipe:
mc-agent warns and continues with Pageant only. To give the pipe to mc-agent,
stop and disable the service from an administrator PowerShell:

```powershell
Stop-Service ssh-agent
Set-Service ssh-agent -StartupType Disabled
```

Clients that do not use Pageant or the default pipe (Git for Windows, for
instance) read `SSH_AUTH_SOCK`:

```powershell
setx SSH_AUTH_SOCK \\.\pipe\openssh-ssh-agent
```

Pageant clients pass requests in a shared memory block whose size they choose:
8 KiB with old PuTTY versions, 256 KiB with recent ones. A reply that does not
fit is answered with a failure. Post-quantum keys are large; use the named pipe
for them.

The executable has no console of its own: `cmd.exe` and PowerShell do not wait
for it, so its output can arrive after the prompt. To use the command line,
pipe its output (`mc-agent public | more`).

WSL, Cygwin and MSYS are covered in [windows.md](windows.md), with the rest of
the Windows details.

## Managing keys

### With ssh-add

Because mc-agent is an SSH agent, the standard tools work:

```sh
ssh-add ~/.ssh/id_ed25519     # store the key on the device and load it
ssh-add -l                    # fingerprints
ssh-add -L                    # public keys
```

- `ssh-add -d` and `ssh-add -D` only make the agent forget keys in memory. They
  do not touch the device, and the keys come back when they expire
  (`-d/--duration`) or when the agent restarts. To delete from the device, use
  `mc-agent delete`.
- `ssh-add -t` (lifetime) and `-c` (confirm) are refused. Use `-d/--duration`
  for the memory lifetime. The one exception is the lifetime `ssh-add` attaches
  by itself to a certificate with a limited validity: it is accepted when it
  ends no earlier than the certificate, which is stored like any other key.
- When the device cannot tell whether it already holds keys (see
  [First key and data safety](#first-key-and-data-safety)), `ssh-add` is refused
  and nothing is written. Store the first key with `mc-agent add --init`.
- Locking (`ssh-add -x`) is not supported.

### With mc-agent

```sh
mc-agent add ~/.ssh/id_ed25519 ~/.ssh/id_rsa   # store one or more key files
mc-agent public                                # list the public keys
mc-agent public -l                             # list the fingerprints
mc-agent public 1                              # only key number 1
mc-agent private 0 > key0.pem                  # export key 0 as PEM
mc-agent delete 2                              # remove key number 2 from the device
mc-agent delete --all                          # remove every key from the device
```

`delete --all` (or `delete -- -1`) asks for a confirmation on the terminal;
`--yes` skips it. Without a terminal and without `--yes` it stops with exit
code 2; answering no prints `Aborted, nothing deleted.` and exits with code 1.
It writes an empty list without reading the device first, so it works even
when the keys cannot be read. A locked device still fails (exit code 4).

Errors are printed on stderr, prefixed with `✘` or `Error:`; results go to
stdout. `mc-agent --version` prints `mc-agent <version>`.

Key numbers are the positions on the device, as shown by `mc-agent public`. An
entry that mc-agent cannot use (for example a type added by a later version)
keeps its number: it is listed as `<type> - unsupported key, kept on the
device` with a warning on stderr, `public N` and `private N` refuse it, and
`delete N` removes it. Deleting or adding a key leaves every other entry byte
for byte as it was. `mc-agent private` prints an unprotected private key:
redirect it to a safe place.

In `public` and `public -l`, control characters in a comment are printed as
`?`, so a key cannot send escape sequences to the terminal.

A key file takes its comment from the OpenSSH container, or from the `.pub`
file next to it. Certificates are stored with their key. A key that is already
on the device, or listed twice, is skipped and reported.

Encrypted key files: mc-agent asks for the passphrase on the terminal, three
tries (an empty answer counts as a wrong one). Without a terminal it stops with
an error. The Moolticute SSH tab uses `mc-agent cli` and cannot add encrypted
keys: add them from a terminal.

### With `mc-agent cli`

Moolticute runs `mc-agent cli` and reads one line of JSON on stdout: an array of
`{"PublicKey", "PrivateKey", "Fingerprint"}` objects, or on failure
`{"error": true, "error_message": "..."}`. Warnings go to stderr. The exit code
is the same as in the other modes. `cli -c add` never asks for confirmation:
when the device cannot tell whether it holds keys, it refuses, whatever the
terminal.

- Element `i` of the `list` array is entry `i` of the device. An entry that
  mc-agent cannot use is replaced by
  `{"PublicKey": "<type> - unsupported key, kept on the device", "PrivateKey": "", "Fingerprint": ""}`
  and reported on stderr; the comment in the JSON is not altered.
- `cli -c delete --num=N` removes entry `N`; `--num=-1` removes every entry,
  without confirmation; any other negative number is a usage error (exit
  code 2) and nothing is written. The number is the position at the time of
  the `list`: if the device changed since (a key added or deleted elsewhere),
  it may designate another key. List again before deleting.
- When the device cannot tell whether it holds keys, `cli -c list` prints `[]`
  with exit code 0 and the warning goes to stderr; the GUI shows an empty list.
- `-p`/`--output_progress`, placed before `cli`, also prints the device
  progress messages on stdout, one JSON object per line, before the result. It
  is ignored by the other commands, whose stdout carries their result.

## First key and data safety

All the keys of a device are stored in one block that is rewritten as a whole on
every change. Moolticute answers with the same "failed" message when no key was
ever stored and when the device refused the read (locked device, no card, prompt
declined). If a write followed a refused read, it would replace the existing keys
with only the new one.

mc-agent therefore writes only after a successful read, or after the absence of
keys is proven. Otherwise it stops with an explicit error and writes nothing.

- **Mooltipass Mini BLE**: the absence of keys is proven without any prompt.
  `ssh-add` and `mc-agent add` work from the first key.
- **Mooltipass Mini (classic)**: the absence cannot be proven. The first key is
  added with `mc-agent add`, which asks you to confirm on the terminal (without
  a terminal the answer is "no"), or with `--init`, which skips the question.
  Use `--init` only on a device that has no SSH keys. `ssh-add` and
  `mc-agent cli -c add` refuse in this case. Once a key is stored, `ssh-add`
  works as usual. `mc-agent public` still works and shows an empty list with a
  warning.
- **Locked device, no card, disconnected device**: explicit error, nothing is
  written (see [Exit codes](#exit-codes)).

## Key types

| Type                            | Support                                                     |
|---------------------------------|-------------------------------------------------------------|
| `ssh-ed25519`                   | Read, sign, add.                                            |
| `ecdsa-sha2-nistp256/384/521`   | Read, sign, add.                                            |
| `ssh-rsa`                       | Read, sign, add.                                            |
| `ssh-mldsa44-ed25519`           | Post-quantum, OpenSSH 10.6 or later. Read, sign, add.       |
| `ssh-dss` (DSA)                 | Read and export only: OpenSSH 10 removed DSA, so it cannot sign. Keys already on a device are kept. |
| `sk-*` (FIDO)                   | Refused, see below.                                         |

Certificates (`*-cert-v01@openssh.com`) are kept with their key for every type
above except DSA.

All keys together are limited to 50 KiB, the limit of the Moolticute SSH node.
A post-quantum key takes about 1.5 KiB. Going over the limit is reported before
anything is written.

### Post-quantum keys

```sh
ssh-keygen -t mldsa44-ed25519 -f ~/.ssh/id_pq
ssh-add ~/.ssh/id_pq
```

When a post-quantum key is stored, mc-agent warns that older versions cannot
read the device anymore: they stop at the first key type they do not know, and
see an empty device. Update mc-agent on every computer that uses the same
Mooltipass before storing such a key. On Windows, use the named pipe for these
keys (see [Windows](#windows)).

### FIDO keys

`sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com` keys are
refused. A FIDO key file only holds a handle: the private key never leaves the
authenticator, which must be present to sign, so mc-agent could not sign with it.
Use the native FIDO2 support of the Mooltipass instead.

## Exit codes

| Code | Meaning                                                                       |
|------|-------------------------------------------------------------------------------|
| 0    | Success.                                                                      |
| 1    | Other error (bad key file, key already present, I/O...).                      |
| 2    | Usage error.                                                                  |
| 3    | Moolticute is not reachable.                                                  |
| 4    | The device is not ready: locked, no card or disconnected.                     |
| 5    | Refused or not confirmed on the device, or ambiguous read; nothing written.   |
| 6    | Timeout.                                                                      |

Every command (`public`, `private`, `add`, `delete`, `cli`) exits with these
codes, and so does the agent when it cannot start. Code 2 also covers a command
line that mc-agent cannot parse. In `cli` mode the code comes with the JSON
error.

Code 5 also covers a confirmation cancelled on the device or not given in time:
Moolticute gives up on some of them after 3 seconds.

When the connection drops, the device locks or the time runs out after the keys
were sent to the device (codes 3, 4 or 6), the message says that the write may
have happened anyway: check with `mc-agent public -l` (or `cli -c list`) before
trying again.

`--timeout DURATION` sets how long a command waits for the device (default 3
minutes: the device may wait for you to confirm on its screen). `--init` is
described in [First key and data safety](#first-key-and-data-safety).

## Troubleshooting

**`ssh-add` says it cannot open a connection to the agent.** `SSH_AUTH_SOCK` is
not set in this shell. Check `echo $SSH_AUTH_SOCK`, or run the `eval` line again.
On macOS, graphical applications need `launchctl setenv`, see
[../init/README.md](../init/README.md).

**`ssh-add -l` says "The agent has no identities".** The device is locked, has
no card, or holds no key. Unlock it and try again; an empty device is read again
on every request, so no restart is needed. Moolticute must be running.

**Slow or stuck.** The device may be waiting for you to confirm a read on its
screen.

**See what the agent does.** Run it in the foreground with logs:

```sh
mc-agent --no-fork --debug --address "$XDG_RUNTIME_DIR/mc-test.sock"
```

For a background agent, write the warnings and errors to a file with
`--log-file ~/.mc-agent.log`. Under systemd, use `journalctl --user -u mc-agent`.

**Stale socket.** mc-agent replaces a socket whose agent is dead. If the start
still fails, the path is not a socket or belongs to another program; the error
message says which.

**Stop the agent.** `eval "$(mc-agent -k)"`, or stop the systemd unit.

**Windows.** See [windows.md](windows.md#troubleshooting).

**Report a problem** at <https://github.com/raoulh/mc-agent/issues> with
`mc-agent --version`, the OS, the Mooltipass model and the `--debug` output.
Remove any key material from it.

# Moolticute ssh-agent

[![CI](https://github.com/raoulh/mc-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/raoulh/mc-agent/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/raoulh/mc-agent)](https://github.com/raoulh/mc-agent/releases/latest)
[![License](https://img.shields.io/badge/license-GPLv3%2B-blue.svg)](http://www.gnu.org/licenses/gpl.html)

`mc-agent` is an SSH agent that keeps your private keys on a Mooltipass device
instead of on your disk. It connects to the
[Moolticute](https://github.com/raoulh/moolticute) daemon to read the keys from
the device when an SSH client asks for them, and forgets them after a period of
inactivity. `ssh`, `git`, PuTTY and any other client that talks to an SSH agent
can use it.

It also manages the keys: add, list, export and delete them from the command
line, or from the SSH tab of the Moolticute application.

Supported platforms: Linux, macOS (Intel and Apple Silicon) and Windows (amd64
and arm64). Supported key types: ed25519, ECDSA, RSA and the post-quantum
`ssh-mldsa44-ed25519` (OpenSSH 10.6+).

On Linux and macOS, mc-agent listens on a local socket, like `ssh-agent`. On
Windows it emulates PuTTY's Pageant and also serves the OpenSSH named pipe.

## Quick start

You need a Mooltipass, with the Moolticute daemon running and the device
unlocked.

### Linux and macOS

```sh
# 1. Install. Other assets: mc-agent-linux-arm64, mc-agent-macos-arm64,
#    mc-agent-macos-amd64, mc-agent-macos-universal.
mkdir -p ~/.local/bin
curl -fsSL -o ~/.local/bin/mc-agent \
  https://github.com/raoulh/mc-agent/releases/latest/download/mc-agent-linux-amd64
chmod +x ~/.local/bin/mc-agent

# 2. Start the agent and point ssh to it (the directory must exist).
mkdir -p -m 700 "$HOME/.cache"
eval "$(~/.local/bin/mc-agent --address "$HOME/.cache/mc-agent.sock" -s)"

# 3. Store a key on the device and check that the agent serves it.
ssh-add ~/.ssh/id_ed25519
ssh-add -l
```

To start the agent in every shell, source
[`contrib/shell/mc-agent.sh`](contrib/shell/mc-agent.sh) from your shell profile
(or use `mc-agent.fish`). To start it at login, use the systemd user unit or the
launchd agent described in [init/README.md](init/README.md).

### Windows

1. Download `mc-agent-windows-amd64.exe` (or `mc-agent-windows-arm64.exe`) from
   the [latest release](https://github.com/raoulh/mc-agent/releases/latest).
2. In Moolticute, open the SSH tab, give the path of the downloaded file and
   enable **Autostart SSH Agent**.
3. mc-agent now answers as Pageant, and on the OpenSSH named pipe
   `\\.\pipe\openssh-ssh-agent`.

If the Windows `ssh-agent` service is running it owns that pipe: see
[docs/windows.md](docs/windows.md).

## Documentation

- [docs/mc-agent.md](docs/mc-agent.md): installation, usage on every platform,
  key management, key types, exit codes and troubleshooting.
- [docs/windows.md](docs/windows.md): Windows setup, Pageant and the OpenSSH
  pipe, PuTTY, Git for Windows, WSL and Cygwin.
- [docs/storage-format.md](docs/storage-format.md): how the keys are stored on
  the device, for contributors.
- [init/README.md](init/README.md): systemd user unit and launchd agent.

## Building from source

Go 1.27 or later is required.

```sh
go install github.com/raoulh/mc-agent@latest
```

## License

GPLv3 or later, see [LICENSE](LICENSE).

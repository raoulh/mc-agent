# mc-agent on Windows

On Windows, mc-agent is a GUI-subsystem program (no console window) that serves
two agent interfaces. Installation and key management are in
[mc-agent.md](mc-agent.md); this page covers what is specific to Windows.

## Install

Download `mc-agent-windows-amd64.exe` (or `-arm64.exe`) from the
[releases](https://github.com/raoulh/mc-agent/releases/latest) and keep it
somewhere stable, for example `C:\Tools\mc-agent.exe`. In the Moolticute SSH tab,
give this path and enable **Autostart SSH Agent**: Moolticute starts mc-agent and
stops it by closing its window.

## Pageant

mc-agent creates the hidden window that Pageant clients look for (PuTTY, Plink,
WinSCP, FileZilla, KeePass...). Nothing to configure on the client.

- If a Pageant is already running, mc-agent prints "a Pageant is already running,
  not starting a second agent" and exits. Close the other Pageant first.
- The client chooses the size of the shared memory block that carries the
  request: 8 KiB with old PuTTY versions, 256 KiB with recent ones. If the reply
  to "list keys" does not fit, mc-agent answers with a failure and logs a message
  that recommends the named pipe. Post-quantum keys are the usual cause.
- Pageant requests are answered one at a time, as in PuTTY's Pageant: while the
  device waits for a confirmation, other Pageant clients wait too. The named
  pipe serves its clients independently.
- The security model is PuTTY's. mc-agent only answers a request whose shared
  memory belongs to the current user (or, in an elevated process, to the
  Administrators group). Any process of the same session can find the window
  and send requests, as with PuTTY.

## OpenSSH named pipe

mc-agent also serves `\\.\pipe\openssh-ssh-agent`, the pipe the Windows OpenSSH
client (`ssh.exe`, `ssh-add.exe`) uses by default. It has no size limit, and only
the current user can connect to it.

| Option             | Effect                                                         |
|--------------------|----------------------------------------------------------------|
| `--no-pipe`        | Pageant only.                                                  |
| `--pipe-name NAME` | Serve `\\.\pipe\NAME` instead. Accepts `NAME` or `\\.\pipe\NAME`; no backslash in `NAME`, local pipes only. |

Programs that read `SSH_AUTH_SOCK` (Git for Windows, for example) can use the
pipe once the variable points to it:

```powershell
setx SSH_AUTH_SOCK \\.\pipe\openssh-ssh-agent
```

Open a new terminal afterwards: `setx` does not change the current one.

### Conflict with the Windows ssh-agent service

The optional Windows `ssh-agent` service owns the same pipe name. When it is
running, mc-agent prints a warning and continues with Pageant only. If neither
Pageant nor the pipe can start, mc-agent exits with an error.

To give the pipe to mc-agent, stop and disable the service from an administrator
PowerShell:

```powershell
Stop-Service ssh-agent
Set-Service ssh-agent -StartupType Disabled
```

To keep the service, give mc-agent another pipe (`--pipe-name mc-agent`) and set
`SSH_AUTH_SOCK=\\.\pipe\mc-agent` for the programs that should use it.

## Command line

Because the executable has no console of its own, `cmd.exe` and PowerShell
start it and return at once; its output is written to the parent console but can
arrive after the prompt. Pipe the output to make the shell wait:

```powershell
mc-agent public | more
mc-agent public -l | Out-String
```

## Encrypted keys

mc-agent asks for a passphrase on a terminal, which a program started by
Moolticute does not have. Add encrypted keys with the Windows OpenSSH client
through the pipe; it asks for the passphrase itself:

```powershell
ssh-add.exe C:\Users\me\.ssh\id_ed25519
```

## WSL

Inside WSL, mc-agent runs as a Linux program and follows the
[Linux instructions](mc-agent.md#linux-and-macos). It must reach the Moolticute
daemon of Windows, which listens on `localhost:30035`.

- **WSL 1** uses the network of Windows: the default
  `-m ws://localhost:30035` works.
- **WSL 2, NAT mode** (the default): `localhost` inside WSL is the WSL virtual
  machine, not Windows, so the default address does not reach Moolticute.
- **WSL 2, mirrored mode**: `localhost` reaches the Windows servers again.
  Enable it on Windows 11 22H2 or later in `%UserProfile%\.wslconfig`, then run
  `wsl --shutdown` and restart WSL:

  ```ini
  [wsl2]
  networkingMode=mirrored
  ```

  See [Accessing network applications with WSL](https://learn.microsoft.com/en-us/windows/wsl/networking#mirrored-mode-networking).

Another way, not tested: skip the Linux agent and use the Windows one from WSL
through its named pipe, by relaying `\\.\pipe\openssh-ssh-agent` to a unix
socket with `npiperelay` and `socat`.

## Cygwin and MSYS

Cygwin and Git Bash cannot use the named pipe directly. Either call the Windows
`ssh.exe` with `SSH_AUTH_SOCK` pointing to the pipe, or bridge Pageant to a unix
socket with [ssh-pageant](https://github.com/cuviper/ssh-pageant):

```sh
eval $(/usr/bin/ssh-pageant -r -a "/tmp/.ssh-pageant-$USERNAME")
```

## Troubleshooting

- **A warning says the pipe is already in use**: the Windows ssh-agent service is
  running, see above.
- **"a Pageant is already running"**: stop the other Pageant (or mc-agent).
- **Output of `mc-agent` is missing or late in a terminal**: pipe it, see
  [Command line](#command-line).
- **A Pageant client fails to list a post-quantum key**: use the named pipe, or
  update PuTTY.
- **More logs**: start mc-agent from a terminal with `--debug`; the console is
  kept in that case.

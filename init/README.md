# init

Ways to run `mc-agent` as a long-lived SSH agent. Install the binary first,
for example `go install github.com/raoulh/mc-agent@latest` then
`install -D "$(go env GOPATH)/bin/mc-agent" ~/.local/bin/mc-agent`
(the files below expect `~/.local/bin/mc-agent`; edit `ExecStart` or
`ProgramArguments` if it lives elsewhere).

For a plain shell session without a service manager, source
[`contrib/shell/mc-agent.sh`](../contrib/shell/mc-agent.sh) (bash, zsh) or
[`contrib/shell/mc-agent.fish`](../contrib/shell/mc-agent.fish) from your shell
startup file. They start the agent in the background on first use and reuse it
afterwards.

## systemd (Linux)

Copy [`mc-agent.service`](mc-agent.service) to
`~/.config/systemd/user/mc-agent.service`, then:

```console
systemctl --user daemon-reload
systemctl --user enable --now mc-agent
```

The agent listens on `$XDG_RUNTIME_DIR/moolticute-ssh-agent.socket` and is
restarted on failure. Point SSH at it from your shell startup file or desktop
environment:

```sh
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/moolticute-ssh-agent.socket"
```

Logs: `journalctl --user -u mc-agent`.

## launchd (macOS)

The plist is a template: `{{ user }}` is replaced by your user name, and
`ProgramArguments` expects `/Users/<user>/.local/bin/mc-agent`.

```console
sed "s/{{ user }}/$USER/g" com.themooltipass.moolticute-ssh-agent.plist \
    > ~/Library/LaunchAgents/com.themooltipass.moolticute-ssh-agent.plist
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.themooltipass.moolticute-ssh-agent.plist
```

The agent listens on `~/Library/Caches/moolticute-ssh-agent.socket`:

```sh
export SSH_AUTH_SOCK="$HOME/Library/Caches/moolticute-ssh-agent.socket"
```

GUI applications do not read your shell startup files; set the variable for
them with `launchctl setenv SSH_AUTH_SOCK "$HOME/Library/Caches/moolticute-ssh-agent.socket"`.

Logs: `~/Library/Logs/moolticute-ssh-agent.log`. To stop and unload:

```console
launchctl bootout "gui/$(id -u)/com.themooltipass.moolticute-ssh-agent"
```

# Starts mc-agent once and points SSH_AUTH_SOCK at it. Copy or link it to
# ~/.config/fish/conf.d/; sourcing it again changes nothing.
#
# mc-agent reuses the agent already listening on the socket, so no state is
# kept in files. Set MC_AGENT_SOCK to use another socket, MC_AGENT_ARGS for
# extra options (for example "--log-file $HOME/.cache/mc-agent.log").

if type -q mc-agent
    if not set -q MC_AGENT_SOCK
        if test (uname -s) = Darwin
            set -l base $TMPDIR
            test -n "$base"; or set base $HOME/Library/Caches
            set MC_AGENT_SOCK (string trim --right --chars=/ $base)/mc-agent.sock
        else if set -q XDG_RUNTIME_DIR
            set MC_AGENT_SOCK $XDG_RUNTIME_DIR/mc-agent.sock
        else
            set MC_AGENT_SOCK $HOME/.cache/mc-agent.sock
        end
    end
    set -l dir (path dirname $MC_AGENT_SOCK)
    test -d $dir; or mkdir -p -m 700 $dir 2>/dev/null

    # fish cannot evaluate sh syntax: read the csh output, "setenv NAME VALUE;".
    # A path with a space comes single-quoted, and never contains a quote.
    for line in (mc-agent --address $MC_AGENT_SOCK -c $MC_AGENT_ARGS 2>/dev/null)
        set -l f (string match --regex --groups-only '^setenv (\S+) (.*);$' -- $line)
        and set -gx $f[1] (string replace --regex '^\x27(.*)\x27$' '$1' -- $f[2])
    end
end

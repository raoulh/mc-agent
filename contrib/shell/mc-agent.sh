# shellcheck shell=sh
# Starts mc-agent once and points SSH_AUTH_SOCK at it. Source it from
# ~/.bashrc, ~/.zshrc or ~/.bash_profile; sourcing it again changes nothing.
#
# mc-agent reuses the agent already listening on the socket, so no state is
# kept in files. Set MC_AGENT_SOCK to use another socket, MC_AGENT_ARGS for
# extra options (for example "--log-file $HOME/.cache/mc-agent.log").

if command -v mc-agent >/dev/null 2>&1; then
    if [ -z "${MC_AGENT_SOCK:-}" ]; then
        case "$(uname -s)" in
            Darwin) MC_AGENT_SOCK="${TMPDIR:-$HOME/Library/Caches}"
                    MC_AGENT_SOCK="${MC_AGENT_SOCK%/}/mc-agent.sock" ;;
            *)      MC_AGENT_SOCK="${XDG_RUNTIME_DIR:-$HOME/.cache}/mc-agent.sock" ;;
        esac
    fi
    # mc-agent does not create the parent of the socket.
    # shellcheck disable=SC2174
    [ -d "${MC_AGENT_SOCK%/*}" ] || mkdir -p -m 700 "${MC_AGENT_SOCK%/*}" 2>/dev/null
    # sh splits MC_AGENT_ARGS into words; zsh would pass it as one argument.
    # shellcheck disable=SC2016
    eval "$(sh -c 'exec mc-agent --address "$1" -s $2' sh "$MC_AGENT_SOCK" "${MC_AGENT_ARGS:-}" 2>/dev/null)" >/dev/null 2>&1
fi

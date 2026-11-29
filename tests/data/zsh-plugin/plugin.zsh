# Test plugin: exercises the zsh runtime features the dotfiles rely on
# (antigen locking, gitstatus-style fifo daemon, prompt hooks).
zmodload zsh/system zsh/datetime
autoload -Uz add-zsh-hook

# Exclusive lock like antigen's cache lock.
: >> ~/.plugin.lock
zsystem flock -t 5 -f _lockfd ~/.plugin.lock || { print PLUGIN-FAIL lock; return 1 }

# Daemon over a fifo, like gitstatusd: background job answers one request.
_fifo=$(mktemp -u /tmp/plugin.XXXXXX)
mkfifo $_fifo $_fifo.req
( read -r req < $_fifo.req; print -r -- "pong:$req" > $_fifo ) &!
print -r -- ping > $_fifo.req
exec {_fd}<$_fifo
sysread -t 5 -i $_fd _reply || { print PLUGIN-FAIL sysread; return 1 }
exec {_fd}<&-
rm -f $_fifo $_fifo.req
[[ $_reply == pong:ping* ]] || { print PLUGIN-FAIL reply; return 1 }

_plugin_precmd() {
  local st=$(git -C ~/repo status --porcelain 2>/dev/null | wc -l)
  PROMPT="%n@%m [git:$(git -C ~/repo rev-parse --abbrev-ref HEAD) ?${st// /}] %# "
}
add-zsh-hook precmd _plugin_precmd
print PLUGIN-LOADED

#!/bin/sh
# PTY consumers: script(1), python pty, tmux server/client. Runs inside Lynux only.
export HOME=/root LANG=C.UTF-8 TERM=xterm-256color
fail() { echo "PTY-FAIL $*"; exit 1; }
cd /tmp
# script: the command sees a terminal; output is captured.
script -qec 'tty; test -t 0 && echo is-a-tty; stty size' /tmp/typescript > /tmp/script.out </dev/null || fail script
grep -q "^/dev/pts/[0-9]" /tmp/script.out || fail script-tty "$(cat /tmp/script.out)"
grep -q is-a-tty /tmp/typescript || fail typescript
echo "script ok"
# python: pty.fork / os.openpty / termios.
python3 - <<'PY' || fail python
import os, pty, termios, tty
pid, fd = pty.fork()
if pid == 0:
    print("isatty", os.isatty(0), os.ttyname(0).startswith("/dev/pts/"))
    print("input", input("prompt> "))
    os._exit(0)
os.write(fd, b"typed\n")
out = b""
while True:
    try:
        d = os.read(fd, 1024)
    except OSError:
        break
    if not d:
        break
    out += d
os.waitpid(pid, 0)
assert b"isatty True True" in out and b"input typed" in out, out
m, s = os.openpty()
tty.setraw(s)
assert termios.tcgetattr(s)[3] & termios.ICANON == 0
os.write(s, b"raw\n")
assert os.read(m, 10) == b"raw\n"
print("python pty ok")
PY
# tmux: detached server, run commands in panes, capture output.
T="tmux -L lynuxtest -f /dev/null"
$T new-session -d -s t -x 100 -y 30 || fail tmux-new
$T send-keys -t t 'echo $((6*7)) > /tmp/tmux.out; tput cols >> /tmp/tmux.out' Enter
for i in $(seq 50); do [ -s /tmp/tmux.out ] && [ "$(wc -l < /tmp/tmux.out)" -ge 2 ] && break; sleep 0.1; done
[ "$(head -1 /tmp/tmux.out)" = 42 ] || fail tmux-cmd "$(cat /tmp/tmux.out)"
[ "$(sed -n 2p /tmp/tmux.out)" = 100 ] || fail tmux-cols "$(cat /tmp/tmux.out)"
$T split-window -t t -h 'sleep 30'
[ "$($T list-panes -t t | wc -l)" = 2 ] || fail tmux-split
$T send-keys -t t.0 'printf "pane%s\n" zero' Enter
sleep 0.5
$T capture-pane -p -t t.0 | grep -q panezero || fail tmux-capture "$($T capture-pane -p -t t.0)"
$T list-sessions | grep -q "^t:" || fail tmux-ls
$T kill-server
sleep 0.2
$T has-session -t t 2>/dev/null && fail tmux-still-running
echo "tmux ok"
echo "TEST PASS pty-tools"

#!/bin/sh
# Full-screen terminal programs driven through tmux: vim, nano, less, htop.
# Runs inside Lynux only (private tmux socket).
export HOME=/root LANG=C.UTF-8 TERM=xterm-256color
fail() { echo "FS-FAIL $*"; $T capture-pane -p -t w 2>/dev/null; exit 1; }
T="tmux -L lynuxtest -f /dev/null"
cd /tmp
# Wait until the pane shows pattern $1.
screen() {
  for i in $(seq 100); do $T capture-pane -p -t w | grep -q -- "$1" && return 0; sleep 0.1; done
  fail "screen: $1"
}
$T new-session -d -s w -x 80 -y 24 || fail tmux-new
n=0
# Back at the shell: echo a fresh marker and wait for it.
shell() { n=$((n+1)); $T send-keys -t w "clear; echo mark-\$((1000+$n))" Enter; screen "^mark-$((1000+n))"; }
shell
# vim: insert, search/replace, write.
printf 'one\ntwo\nthree\n' > v.txt
$T send-keys -t w 'vim -N -u NONE v.txt' Enter
screen '"v.txt" 3L'
$T send-keys -t w 'ggOzero' Escape ':%s/two/TWO/' Enter ':wq' Enter
shell
[ "$(tr '\n' ' ' < v.txt)" = "zero one TWO three " ] || fail vim "$(cat v.txt)"
echo "vim ok"
# nano: type, save with ^O, exit with ^X.
$T send-keys -t w 'nano -I n.txt' Enter
screen "GNU nano"
$T send-keys -t w 'typed in nano'
$T send-keys -t w C-o
screen "File Name to Write\|Write to File"
$T send-keys -t w Enter
screen "Wrote 1 line"
$T send-keys -t w C-x
shell
[ "$(cat n.txt)" = "typed in nano" ] || fail nano "$(cat n.txt)"
echo "nano ok"
# less: page and search.
seq 1 1000 > l.txt
$T send-keys -t w 'less l.txt' Enter
screen "^23$"
$T send-keys -t w '/^777$' Enter
screen "^777$"
$T send-keys -t w q
shell
echo "less ok"
# htop: meters and process list from /proc; quit with q.
$T send-keys -t w 'clear; htop' Enter
screen "Mem\["
screen "Load average"
screen "htop"
$T send-keys -t w q
shell
echo "htop ok"
$T kill-server
echo "TEST PASS fullscreen"

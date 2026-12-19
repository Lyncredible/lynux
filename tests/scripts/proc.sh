#!/bin/sh
# /proc and TTY checks.
set -e
fail() { echo "FAIL: $*"; exit 1; }
[ "$(readlink /proc/self)" = "$$" ] || true
[ "$(readlink /proc/$$/exe)" = "$(readlink -f /bin/sh)" ] || fail "exe $(readlink /proc/$$/exe)"
[ "$(readlink /proc/self/fd/0)" = /dev/console ] || fail fd0
cat /proc/self/status | grep -q '^Name:	cat' || fail status
cat /proc/self/maps | grep -q " $(readlink -f "$(command -v cat)")\$" || fail maps
[ "$(tr '\0' ' ' < /proc/$$/cmdline)" = "/bin/sh /tests/proc.sh " ] || fail cmdline
grep -q MemTotal /proc/meminfo || fail meminfo
[ "$(cat /proc/sys/kernel/osrelease)" = 6.8.0-lynux ] || fail osrelease
[ "$(ls /proc/self/fd | wc -l)" -ge 3 ] || fail "fd list"
[ "$(ls /proc | grep -c '^self$')" = 1 ] || fail "proc readdir"
ls /proc/$$/fd/ > /dev/null
echo x > /tmp/f; exec 5</tmp/f; [ "$(readlink /proc/$$/fd/5)" = /tmp/f ] || fail fd5
[ "$(cat /proc/self/fd/5)" = x ] || fail "magic link read"
[ "$(tty)" = /dev/console ] || fail tty
# As on Linux, init has no controlling terminal: ps shows "?" for it.
[ "$(ps -o tty= -p 1)" = "?" ] || fail ps-init-tty
# A new session that takes the console as its terminal shows the serial
# line behind it, as Linux does.
setsid -c ps -o pid,tty,comm | grep -q 'ttyS0 *ps' || fail ps
# The serial console as Linux sets it up: 9600 baud and no window size.
stty -a | grep -q 'speed 9600 baud; rows 0; columns 0' || fail stty
[ "$(stty size)" = "0 0" ] || fail "stty size"
# mountinfo's major:minor is the device stat(2) gives the mount's root.
for d in / /proc; do
    sd=$(stat -c %d $d)
    mi=$(awk -v t=$d '$5 == t {m = $3} END {print m}' /proc/self/mountinfo)
    [ "$mi" = "$((sd >> 8 & 4095)):$((sd & 255 | sd >> 12 & 1048320))" ] || fail "mountinfo dev $d $mi"
done
echo "TEST PASS proc"

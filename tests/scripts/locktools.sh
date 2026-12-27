#!/bin/sh
# flock(1) and lslocks(8) (util-linux) over flock(2) and /proc/locks.
[ -e /dev/null ] || : > /dev/null
cd /tmp
: > f
flock -n f -c 'echo free ok'
( flock -x 9; echo held; sleep 2 ) 9>f &
sleep 0.5
flock -n f -c true; echo "busy rc $?"
flock -w 0.2 -s f -c true; echo "timeout rc $?"
lslocks -n -o TYPE,MODE,M,START,END | grep FLOCK | tr -s " "
wait
flock -s f -c 'flock -s -n f -c "echo nested shared ok"'
flock -x f -c 'flock -n f -c true; echo "nested ex rc $?"'
exec 8>g
# Not by lslocks -p: older ones, as CI's 2.39, seem to go by the locker's pid,
# flock's own, which has ended.
fd8() { echo "fd 8: $(grep -c 'lock:.*FLOCK  *ADVISORY  *WRITE' /proc/$$/fdinfo/8)"; }
flock -x 8 && fd8
flock -u 8 && fd8
echo "TEST PASS locktools"

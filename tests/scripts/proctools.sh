#!/bin/sh
# procps and shell timing against real accounting: ps, top, uptime, free, bash time.
export HOME=/root LANG=C TERM=xterm COLUMNS=200
fail() { echo "PROCTOOLS-FAIL $*"; exit 1; }
cd /tmp
# Busy for 10 s: still running at top's second sample after the 6 s
# sleep, ps and the load checks, even on a slow host.
python3 -c 'import time
t=time.time()
while time.time()-t < 10: pass' &
busy=$!
sleep 6
# ps: busy process is running, uses most of the CPU, has accumulated time.
# The VM may get less than a full host CPU when the host is busy (parallel
# test runs; Lynux has no steal time), so the CPU-time bounds leave room.
line=$(ps -o pid=,stat=,pcpu=,time=,comm= -p $busy)
set -- $line
[ "$1" = $busy ] || fail ps-pid "$line"
case "$2" in R*) ;; *) fail ps-stat "$line" ;; esac
[ "${3%.*}" -ge 40 ] || fail ps-pcpu "$line"
case "$4" in 00:00:0[3-6]) ;; *) fail ps-time "$line" ;; esac
ps aux | grep -q "^root  *$busy .* python3" || fail ps-aux "$(ps aux)"
# Session flags: init stays in the kernel's session 0 (not a leader).
ps -o stat= -p 1 | grep -q s && fail ps-session "$(ps -o stat= -p 1)"
[ "$(ps -o sid= -p 1 | tr -d ' ')" = 0 ] || fail ps-sid "$(ps -o sid= -p 1)"
# Load average rises once sampled (every 5 s).
load=$(cut -d' ' -f1 /proc/loadavg)
# One 5 s sample of load 1: 1 - e^(-5/60) = 0.08.
[ "${load%.*}${load#*.}" -ge 5 ] || fail loadavg "$(cat /proc/loadavg)"
uptime | grep -q "load average: [0-9]" || fail uptime
# top: CPU usage and the busy process.
top -b -n2 -d0.5 > top.out || fail top-run
tail -n +$(grep -n '^top -' top.out | tail -1 | cut -d: -f1) top.out > top2.out
# The busy loop calls time.time(): a real clock_gettime syscall each time
# (no vDSO), so system time can be large where reading the clock is slow
# (nested virtualization on CI). Require a busy CPU with a clear user share
# (of all CPUs: one of n is busy).
n=$(nproc)
us=$(grep '^%Cpu' top2.out | sed 's/.*: *\([0-9.]*\) us.*/\1/')
id=$(grep '^%Cpu' top2.out | sed 's/.* \([0-9.]*\) id.*/\1/')
[ $(( ${us%.*} * n )) -ge 25 ] && [ $(( (100 - ${id%.*}) * n )) -ge 90 ] || fail top-cpu "$(grep '^%Cpu' top2.out)"
grep -q "^ *$busy root .* R .* python3" top2.out || fail top-proc "$(head -12 top2.out)"
grep -q "^MiB Mem" top2.out || fail top-mem
free -m | grep -q "^Mem:" || fail free
wait $busy
# bash time: CPU time of a busy command (user+sys: time.time() is a syscall
# here), ~0 for sleep.
ms() { echo "$1" | sed -n "s/^$2\t0m\([0-9]*\)\.\([0-9]*\)s$/\1\2/p" | sed 's/^0*//;s/^$/0/'; }
out=$( { bash -c 'time python3 -c "
import time
t = time.time()
while time.time() - t < 0.5: pass"' ; } 2>&1 )
[ $(( $(ms "$out" user) + $(ms "$out" sys) )) -ge 300 ] || fail time-busy "$out"
out=$( { bash -c 'time sleep 0.3' ; } 2>&1 )
[ "$(ms "$out" real)" -ge 290 ] && [ $(( $(ms "$out" user) + $(ms "$out" sys) )) -le 150 ] || fail time-sleep "$out"
# A process that calls setsid leads its own session.
setsid sleep 5 &
sleep 0.5
ps -o stat= -p $! | grep -q s || fail ps-leader "$(ps -o stat= -p $!)"
kill $!
echo "TEST PASS proctools"

#!/bin/sh
# cgroup v2 from the shell: mount, a pids-limited "jail" that refuses a
# fork, ps showing membership, CPU and memory accounting from python.
set -e
export LANG=C.UTF-8 PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/tmp
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t cgroup2 cgroup2 /sys/fs/cgroup
[ "$(stat -fc %T /sys/fs/cgroup)" = cgroup2fs ]
[ "$(findmnt -n -o FSTYPE /sys/fs/cgroup)" = cgroup2 ]
cd /sys/fs/cgroup
grep -qw pids cgroup.controllers
echo "+pids +cpu +memory" > cgroup.subtree_control
mkdir jail work
echo 3 > jail/pids.max
# dash in the jail: itself plus two sleeps fit, the third fork fails.
# The sleeps must outlast the membership and accounting steps, which take
# a few seconds on a busy host without KVM, so that rmdir below sees them.
st=0
sh -c 'echo $$ > /sys/fs/cgroup/jail/cgroup.procs; for i in 1 2 3 4; do sleep 8 & done; wait' 2> /tmp/err || st=$?
grep -q "Cannot fork" /tmp/err || { cat /tmp/err; exit 1; }
[ "$st" != 0 ] && [ "$(cat jail/pids.events)" = "max 1" ]
echo "pids ok"
# Membership as ps and /proc show it.
sh -c 'echo $$ > /sys/fs/cgroup/work/cgroup.procs; exec sleep 30' &
pid=$!
sleep 0.5
[ "$(ps -o cgroup= -p $pid)" = "0::/work" ]
[ "$(cat /proc/$pid/cgroup)" = "0::/work" ]
[ "$(cat work/cgroup.procs)" = "$pid" ]
grep -q "populated 1" work/cgroup.events
kill $pid
wait $pid || true
grep -q "populated 0" work/cgroup.events
echo "membership ok"
# Accounting: CPU time and resident memory of what runs inside.
python3 - <<'EOF'
import os, time
open("/sys/fs/cgroup/work/cgroup.procs", "w").write("0")
t = time.time()
while time.time() - t < 0.3:
    pass
b = bytearray(32 << 20)
for i in range(0, len(b), 4096):
    b[i] = 1
cpu = dict(l.split() for l in open("/sys/fs/cgroup/work/cpu.stat"))
mem = int(open("/sys/fs/cgroup/work/memory.current").read())
assert int(cpu["usage_usec"]) > 200000, cpu
assert mem > 30 << 20, mem  # charged after the move: the 32 MiB buffer
print("accounting ok")
EOF
# The jail's sleeps outlive the shell; rmdir waits until it is empty.
rmdir jail 2>/dev/null && exit 1
while grep -q "populated 1" jail/cgroup.events; do sleep 0.2; done
rmdir jail work
[ ! -e jail ]
echo "TEST PASS cgroup-tools"

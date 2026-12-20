#!/bin/sh
# util-linux and coreutils process tools whose output depends on the
# kernel: resource limits, nice and I/O priorities, scheduling policies,
# CPU affinity, namespaces, signals, exec argument limits. Prints ABI lines
# compared against Linux (tests/compare-tools.sh). Leaves out pids, times
# and RAM-sized limits (CHILD_MAX): they differ between the two machines.
set -u
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
rc() { "$@" 2>&1; echo "rc=$?"; }
one() { tr '\n' ' '; }
# GNU coreutils where the host defaults to uutils (Ubuntu 26.04), also
# for nested runs (nice nice, sh -c).
mkdir -p /tmp/gnubin
for t in nice timeout nohup env; do
    [ -x /usr/bin/gnu$t ] && ln -sf /usr/bin/gnu$t /tmp/gnubin/$t
done
export PATH=/tmp/gnubin:$PATH

echo "ABI prlimit $(prlimit --noheadings -o RESOURCE,SOFT,HARD --pid $$ | grep -v 'NPROC\|SIGPENDING\|MEMLOCK' | tr -s ' ' | one)"
echo "ABI prlimit-set $(prlimit --nofile=512:1024 --stack=4194304 sh -c 'ulimit -Sn; ulimit -Hn; ulimit -s' | one)"
echo "ABI prlimit-raise $(rc setpriv --reuid=1000 --regid=1000 --clear-groups prlimit --nofile=2000000:2000000 true | one)"
echo "ABI ulimit $(sh -c 'ulimit -c; ulimit -f; ulimit -v; ulimit -t' | one)"

echo "ABI nice $(nice) $(nice -n 5 nice) $(nice -n 50 nice) $(nice -n -50 nice)"
echo "ABI nice-user $(setpriv --reuid=1000 --regid=1000 --clear-groups sh -c 'nice -n 3 nice; nice -n -1 nice 2>&1' | one)"
sleep 30 & bg=$!
renice -n 7 -p $bg >/dev/null
echo "ABI renice $(ps -o ni= -p $bg | tr -d ' ') $(cut -d' ' -f19 /proc/$bg/stat)"
echo "ABI renice-user $(rc setpriv --reuid=1000 --regid=1000 --clear-groups renice -n 1 -p $bg | sed "s/$bg/PID/g" | one)"
kill $bg; wait $bg 2>/dev/null

echo "ABI ionice $(ionice) $(ionice -c2 -n4 ionice) $(ionice -c3 ionice) $(ionice -c1 -n0 ionice)"
echo "ABI ionice-user $(rc setpriv --reuid=1000 --regid=1000 --clear-groups ionice -c1 true | one)"

echo "ABI chrt-max $(chrt -m | one)"
echo "ABI chrt $(chrt -p $$ | sed 's/pid [0-9]*'"'"'s/pid PID'"'"'s/g' | one)"
echo "ABI chrt-fifo $(chrt -f 10 sh -c 'chrt -p $$' | sed 's/pid [0-9]*'"'"'s/pid PID'"'"'s/g' | one)"
echo "ABI chrt-batch $(chrt -b 0 sh -c 'chrt -p $$' | sed 's/pid [0-9]*'"'"'s/pid PID'"'"'s/g' | one)"
echo "ABI chrt-idle $(chrt -i 0 sh -c 'chrt -p $$' | sed 's/pid [0-9]*'"'"'s/pid PID'"'"'s/g' | one)"
echo "ABI chrt-bad $(rc chrt -f 100 true | one)"
echo "ABI chrt-user $(rc setpriv --reuid=1000 --regid=1000 --clear-groups chrt -f 1 true | one)"

echo "ABI taskset $(taskset -c 0 sh -c 'taskset -cp $$' | sed 's/pid [0-9]*'"'"'s/pid PID'"'"'s/g' | one)"
echo "ABI taskset-bad $(rc taskset -c 4095 true | sed 's/pid [0-9]*'"'"'s/pid PID'"'"'s/g' | one)"

echo "ABI timeout $(rc timeout 0.2 sleep 5 | one) $(rc timeout -s KILL 0.2 sleep 5 | one) $(rc timeout 5 true | one)"
echo "ABI timeout-preserve $(rc timeout --preserve-status 0.2 sleep 5 | one)"
echo "ABI kill-l $(kill -l | one)"
echo "ABI kill-l-num $(kill -l 9) $(kill -l 64) $(kill -l 137)"
sh -c 'kill -s USR1 $$' ; echo "ABI usr1 rc=$?"
echo "ABI kill-none $(rc kill -0 999999 | sed 's/.*: //' | one)"

echo "ABI getconf $(getconf ARG_MAX) $(getconf OPEN_MAX) $(getconf NGROUPS_MAX)"
echo "ABI argmax-low $(prlimit --stack=262144 getconf ARG_MAX) $(prlimit --stack=65536 getconf ARG_MAX) $(prlimit --stack=unlimited getconf ARG_MAX)"
echo "ABI xargs $(env -i /usr/bin/xargs --show-limits </dev/null 2>&1 | one)"

echo "ABI unshare-uts $(unshare -u sh -c 'hostname inner; hostname') $(hostname)"
echo "ABI unshare-pid $(unshare -pf --mount-proc sh -c 'echo $$; ps -o pid= | tr -d " " | sort -n | head -1')"
echo "ABI unshare-user $(unshare -Ur sh -c 'id -u; id -g; cat /proc/self/uid_map | tr -s " "' | one)"
echo "ABI unshare-ipc $(unshare -i sh -c 'ipcmk -Q >/dev/null; ipcs -q | grep -c 0x') $(ipcs -q | grep -c 0x)"
sleep 30 & bg=$!
echo "ABI nsenter $(nsenter -t $bg -u hostname) $(rc nsenter -t 999999 -u true | sed 's/999999/NOPID/' | one)"
kill $bg; wait $bg 2>/dev/null

echo "ABI setsid $(setsid -w sh -c 'ps -o sid=,pgid=,tpgid= -p $$ | awk "{print (\$1==\$2), \$3}"' | one)"
echo "ABI nohup $(cd /tmp && nohup sh -c 'grep SigIgn /proc/self/status; echo out' </dev/null 2>&1 | one) $(cat /tmp/nohup.out 2>/dev/null | one)"
echo "ABI env $(env -i A=1 B= env | one) $(rc env -u PATH sh -c 'echo ${PATH-unset}' | one)"
echo "TEST PASS proc-tools"

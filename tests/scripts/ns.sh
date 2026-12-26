#!/bin/sh
# Namespace and scheduling tools: unshare, nsenter, chrt, ionice, taskset,
# nice/renice, prlimit.
set -e
export LANG=C.UTF-8
host=$(hostname)
[ "$(unshare -u sh -c 'hostname inner && hostname')" = inner ]
[ "$(hostname)" = "$host" ]
mkdir -p /tmp/nsmnt
unshare -m sh -c 'mount -t tmpfs none /tmp/nsmnt && touch /tmp/nsmnt/x && grep -q " /tmp/nsmnt " /proc/self/mounts'
[ ! -e /tmp/nsmnt/x ]
if grep -q " /tmp/nsmnt " /proc/self/mounts; then exit 1; fi
echo "unshare ok"
# A long-lived namespace that nsenter joins by pid.
unshare -um sh -c 'hostname held; mount -t tmpfs none /tmp/nsmnt; echo hi > /tmp/nsmnt/f; exec sleep 30' &
pid=$!
for i in 1 2 3 4 5 6 7 8 9 10; do
    [ "$(cat /proc/$pid/comm 2>/dev/null)" = sleep ] && break
    sleep 0.2
done
[ "$(nsenter -t $pid -u hostname)" = held ]
[ "$(nsenter -t $pid -m cat /tmp/nsmnt/f)" = hi ]
[ "$(readlink /proc/$pid/ns/uts)" != "$(readlink /proc/self/ns/uts)" ]
kill $pid
wait $pid || true
echo "nsenter ok"
chrt -f 10 sh -c 'chrt -p $$' | grep -q "SCHED_FIFO"
chrt -r 5 sh -c 'chrt -p $$' | grep -q "priority: 5"
ionice -c 3 sh -c 'ionice -p $$' | grep -q idle
ionice -c 2 -n 4 sh -c 'ionice -p $$' | grep -q "best-effort: prio 4"
taskset -c 0 true
[ "$(nice -n 7 nice)" = 7 ]
renice -n 3 -p $$ >/dev/null
prlimit --nofile=256:512 sh -c 'ulimit -n' | grep -q 256
echo "sched ok"
# An unprivileged user can't do any of it.
if setpriv --reuid=1000 --regid=1000 --clear-groups unshare -u true 2>/dev/null; then exit 1; fi
if setpriv --reuid=1000 --regid=1000 --clear-groups chrt -f 1 true 2>/dev/null; then exit 1; fi
# ... except inside a user namespace of its own.
U="setpriv --reuid=1000 --regid=1000 --clear-groups"
mkdir -p /tmp/un && chown 1000:1000 /tmp/un
[ "$($U unshare -r id -u)" = 0 ]
[ "$($U unshare -r cat /proc/self/uid_map | tr -s ' ')" = " 0 1000 1" ]
[ "$($U unshare --map-user=5 --map-group=6 sh -c 'echo $(id -u) $(id -g)')" = "5 6" ]
[ "$($U unshare -ru sh -c 'hostname inner && hostname')" = inner ]
[ "$(hostname)" != inner ]
[ "$($U unshare -rm sh -c 'mount -t tmpfs none /tmp/un && touch /tmp/un/f && stat -c %u /tmp/un/f')" = 0 ]
[ ! -e /tmp/un/f ]
[ "$($U unshare -r stat -c %u /)" = 65534 ]
if $U unshare -r touch /etc/userns 2>/dev/null; then exit 1; fi
# nsenter -U into a held user namespace, as its owner.
$U unshare -ru sh -c 'hostname uheld; exec sleep 30' &
pid=$!
for i in 1 2 3 4 5 6 7 8 9 10; do
    [ "$(cat /proc/$pid/comm 2>/dev/null)" = sleep ] && break
    sleep 0.2
done
[ "$($U nsenter -t $pid -U -u --preserve-credentials hostname)" = uheld ]
[ "$($U nsenter -t $pid -U --preserve-credentials id -u)" = 0 ]
kill $pid
wait $pid || true
echo "userns ok"
# PID namespaces: a shell as pid 1 with its own /proc; ps sees only it.
[ "$(unshare -pf --mount-proc sh -c 'echo $$')" = 1 ]
[ "$(unshare -pf --mount-proc ps -e -o pid= | tr -d ' ')" = 1 ]
[ "$(unshare -pf --mount-proc sh -c 'sleep 5 &
    while read -r c </proc/2/comm && [ "$c" != sleep ]; do :; done # its exec
    ps -e -o pid=,comm=' | tr -s " " | sed "s/^ //")" = "1 sh
2 sleep
3 ps" ]
[ "$(unshare -pf --mount-proc sh -c 'cat /proc/self/stat | cut -d" " -f1,4')" = "2 1" ]
# nsenter -p joins a live namespace; its init ignores SIGTERM (no handler)
# but SIGKILL from outside ends it.
unshare -pf --mount-proc sleep 30 &
pid=$!
for i in 1 2 3 4 5 6 7 8 9 10; do
    child=$(pgrep -P $pid sleep || true)
    [ -n "$child" ] && break
    sleep 0.2
done
[ "$(nsenter -t $child -p -m sh -c 'echo $$; ps -e -o pid= | tr -d " " | head -1')" = "2
1" ]
kill $child
sleep 0.3
[ -d /proc/$child ]
kill -KILL $child
wait $pid || true
[ ! -d /proc/$child ]
echo "pidns ok"
# Network namespaces: an HTTP server outside on 127.0.0.1:8000, another on
# the same port inside a new namespace (as root, and as uid 1000 owning its
# user namespace); each curl reaches only its own.
mkdir -p /tmp/web/outer /tmp/web/inner && echo outer > /tmp/web/outer/who && echo inner > /tmp/web/inner/who
chmod -R a+rX /tmp/web
(cd /tmp/web/outer && exec python3 -m http.server -b 127.0.0.1 8000 >/dev/null 2>&1) &
web=$!
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    curl -s http://127.0.0.1:8000/who >/dev/null && break
    sleep 0.3
done
unshare -n python3 /tests/netns.py /tmp/web/inner
$U unshare -rn python3 /tests/netns.py /tmp/web/inner
[ "$(curl -s http://127.0.0.1:8000/who)" = outer ]
# ss (through /proc/net): the outer server and its process; none inside.
ss -tlnpH 2>/dev/null | grep -q "127.0.0.1:8000 .*python3"
[ -z "$(unshare -n ss -tlnH 2>/dev/null)" ]
[ "$(readlink /proc/self/ns/net)" != "$(unshare -n readlink /proc/self/ns/net)" ]
kill $web
echo "netns ok"
# iproute2 over netlink: the initial namespace's address and routes; a new
# namespace (uid 1000's) configured with ip, serving HTTP on its own address.
ip -br addr show eth0 | grep -q " 10.0.2.15/24"
ip route | grep -q "^default via 10.0.2.2 dev eth0"
ip route get 1.1.1.1 | grep -q "via 10.0.2.2 dev eth0 src 10.0.2.15"
$U unshare -rn sh -ec '
ip -br link | grep -q "^lo .*DOWN"
ip link set lo up
ip addr add 10.9.0.1/24 dev lo
ip -4 -br addr show lo | grep -q " 10.9.0.1/24"
# A prefix on lo is a local-table route only (Linux 7.0): none in main.
routes=$(ip route)
if printf "%s\n" "$routes" | grep -q "^10.9.0.0/24"; then exit 1; fi
ip route show table local | grep -q "^local 10.9.0.0/24 dev lo proto kernel scope host src 10.9.0.1"
ip route show table local | grep -q "^broadcast 10.9.0.255 dev lo proto kernel scope link src 10.9.0.1"
(cd /tmp/web/inner && exec python3 -m http.server -b 10.9.0.1 8001 >/dev/null 2>&1) &
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    r=$(curl -s http://10.9.0.1:8001/who) && break
    sleep 0.3
done
ss -tlnH 2>/dev/null | grep -q "^LISTEN .* 10.9.0.1:8001 "
if ss -tlnH 2>/dev/null | grep -q ":8000 "; then exit 1; fi
kill $!
[ "$r" = inner ]
ip addr del 10.9.0.1/24 dev lo
addrs=$(ip -4 addr show lo)
if printf "%s\n" "$addrs" | grep -q 10.9.0.1; then exit 1; fi
'
echo "ip ok"
# Time namespaces: a shifted boot clock for uptime, entered with nsenter.
up=$(cut -d. -f1 /proc/uptime)
u2=$(unshare -T --boottime 86400 -f cut -d. -f1 /proc/uptime)
[ $((u2 - up)) -ge 86400 ] && [ $((u2 - up)) -le 86410 ] || { echo "FAIL boottime $up $u2"; exit 1; }
unshare -T --boottime 172800 -f uptime | grep -q "up 2 days" || { unshare -T --boottime 172800 -f uptime; echo "FAIL uptime"; exit 1; }
unshare -T --monotonic 1000 -f sleep 5 &
sleep 1
p=$(pgrep -n -x sleep)
[ "$(readlink /proc/$p/ns/time)" != "$(readlink /proc/self/ns/time)" ] || { echo "FAIL time ns"; exit 1; }
grep -q "monotonic *1000 *0" /proc/$p/timens_offsets || { cat /proc/$p/timens_offsets; echo "FAIL offsets"; exit 1; }
m=$(nsenter -t "$p" -T python3 -c 'import time; print(int(time.monotonic()))')
[ "$m" -ge 1000 ] || { echo "FAIL nsenter $m"; exit 1; }
lsns -t time | grep -q "unshare\|sleep" || { lsns -t time; echo "FAIL lsns"; exit 1; }
kill $p; wait
echo "timens ok"
echo "TEST PASS ns-tools"

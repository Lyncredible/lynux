#!/bin/sh
# Everyday tools: compressors and archivers, text tools, dmesg, vmstat,
# process and file inspectors.
set -e
export LANG=C.UTF-8 PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
cd /tmp
seq 1 5000 > a.txt
for c in xz bzip2 zstd; do
    $c -k -c a.txt > a.$c
    $c -d -c a.$c | cmp - a.txt
done
mkdir -p z/d && cp a.txt z/d/ && zip -qr z.zip z && rm -rf z && unzip -q z.zip && cmp z/d/a.txt a.txt
find z | cpio -o -H newc 2>/dev/null > z.cpio && rm -rf z && cpio -id < z.cpio 2>/dev/null && cmp z/d/a.txt a.txt
mkdir -p r && rsync -a z/ r/ && cmp r/d/a.txt a.txt
printf 'x 1\nyy 2\n' | column -t | grep -q '^yy  2$'
[ "$(echo '2^10' | bc)" = 1024 ]
printf 'a\nb\n' > p1 && printf 'a\nc\n' > p2 && diff -u p1 p2 > p.diff || true
patch -s p1 < p.diff && cmp p1 p2
echo "files ok"
dmesg | grep -q "Lynux"
dmesg | head -1 | grep -Eq '^\[ *[0-9]+\.[0-9]{6}\] '
! setpriv --reuid=1000 --regid=1000 --clear-groups dmesg 2>/dev/null
# dmesg reads /dev/kmsg: user records, levels, follow mode.
echo "<5>tools marker" > /dev/kmsg
dmesg -x | grep -q "^user  :notice: .*tools marker$"
(sleep 1; echo "tools follow" > /dev/kmsg) &
timeout 5 dmesg -w | grep -m1 -q "tools follow"
vmstat 1 2 | tail -1 | awk '{exit !($4 > 0)}'
sysctl -n kernel.ostype | grep -q Linux
echo "kernel ok"
sleep 30 & sp=$!
pstree -p | grep -q "sleep($sp)"
exec 7< a.txt
lsof -p $$ 2>/dev/null | grep -q a.txt
fuser a.txt 2>/dev/null | grep -q $$
exec 7<&-
kill $sp
who >/dev/null; w >/dev/null
echo "procs ok"
nc -l -p 7070 > got.txt & np=$!
sleep 0.5
printf 'over nc\n' | nc -q 1 127.0.0.1 7070 || printf 'over nc\n' | nc -N 127.0.0.1 7070
wait $np || true
grep -q "over nc" got.txt
socat -u OPEN:a.txt TCP-LISTEN:7071,reuseaddr & sp=$!
sleep 0.5
socat -u TCP:127.0.0.1:7071 CREATE:b.txt
wait $sp
cmp a.txt b.txt
# Statistics: ss -s, ip -s link, nstat, after loopback traffic and a ping.
ss -s | grep -Eq '^TCP: +[0-9]+ \(estab'
ping -c 1 -W 2 127.0.0.1 > /dev/null
nstat -az IcmpOutEchos TcpActiveOpens | awk '$2 > 0 {n++} END {exit n != 2}'
ip -s link show lo | awk '/RX:/ {getline; exit !($2 > 0)}'
echo "net ok"
echo "TEST PASS tools"

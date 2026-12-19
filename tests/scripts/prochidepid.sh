#!/bin/sh
# proc mount options hidepid=, gid= and subset=pid: shown in /proc/mounts
# and mountinfo in Linux's order, enforced for an unprivileged user, and
# changed by remount. Expected output is Linux's (Ubuntu 7.0 kernel).
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc 2>/dev/null
mkdir -p /p0 /p1 /p2 /p3 /p4 /p5
out() {
mount -t proc proc /p0
mount -t proc -o hidepid=1 proc /p1; echo "m1 $?"
mount -t proc -o hidepid=invisible,gid=5 proc /p2; echo "m2 $?"
mount -t proc -o subset=pid proc /p3; echo "m3 $?"
mount -t proc -o hidepid=4 proc /p4; echo "m4 $?"
mount -t proc -o hidepid=9 proc /p5 2>/dev/null; echo "m5 $?"
mount -t proc -o subset=bogus proc /p5 2>/dev/null; echo "m6 $?"
mount -t proc -o foo=1 proc /p5 2>/dev/null; echo "m7 $?"
# Numbers parse as C does (0x hex, leading 0 octal); an empty subset is EINVAL.
for o in hidepid=0x2 hidepid=02 hidepid=010 gid=0x5 subset=; do
  mount -t proc -o $o proc /p5 2>/dev/null; echo "m8 $o $? $(grep ' /p5 ' /proc/mounts)"
  umount /p5 2>/dev/null
done
grep -E ' /p[0-5] ' /proc/mounts
grep -E ' /p[0-5] ' /proc/self/mountinfo | cut -d' ' -f5-
U="setpriv --reuid=1000 --regid=1000 --clear-groups"
G="setpriv --reuid=1000 --regid=1000 --groups=5"
r() { "$@" >/dev/null 2>/tmp/e; echo "rc=$? $(sed 's/^[^:]*: //' /tmp/e | head -1)"; }
# ls's own wording differs between GNU and other ls builds; keep the error.
rl() { "$@" >/dev/null 2>/tmp/e; echo "rc=$? $(sed 's/.*: //' /tmp/e | head -1)"; }
for p in p0 p1 p2 p4; do
  echo "$p ls1 $($U ls /$p | grep -cx 1) self $($U sh -c "ls /$p | grep -c self")"
  echo "$p stat1 $($U stat -c '%a %u' /$p/1 2>&1)"
  echo "$p cat1 $(r $U cat /$p/1/comm)"
  echo "$p lsdir1 $(rl $U ls /$p/1)"
  echo "$p selfstat $(r $U cat /$p/self/comm)"
  echo "$p g5 $($G ls /$p | grep -cx 1) $(r $G cat /$p/1/comm)"
done
echo "p3 root $(ls /p3 | grep -v '^[0-9]*$' | tr '\n' ' ')"
echo "p3 lookup $(r cat /p3/meminfo) $(r cat /p3/1/comm)"
mount -o remount,hidepid=0 /p2; echo "rem $? $(grep ' /p2 ' /proc/mounts)"
echo "p2 after $($U ls /p2 | grep -cx 1)"
mount -o remount,subset=pid /p0; echo "rem0 $? $(grep ' /p0 ' /proc/mounts)"
}
out > /tmp/got
cat > /tmp/want <<'W'
m1 0
m2 0
m3 0
m4 0
m5 32
m6 32
m7 32
m8 hidepid=0x2 0 proc /p5 proc rw,relatime,hidepid=invisible 0 0
m8 hidepid=02 0 proc /p5 proc rw,relatime,hidepid=invisible 0 0
m8 hidepid=010 32 
m8 gid=0x5 1 
m8 subset= 32 
proc /p0 proc rw,relatime 0 0
proc /p1 proc rw,relatime,hidepid=noaccess 0 0
proc /p2 proc rw,relatime,gid=5,hidepid=invisible 0 0
proc /p3 proc rw,relatime,subset=pid 0 0
proc /p4 proc rw,relatime,hidepid=ptraceable 0 0
/p0 rw,relatime - proc proc rw
/p1 rw,relatime - proc proc rw,hidepid=noaccess
/p2 rw,relatime - proc proc rw,gid=5,hidepid=invisible
/p3 rw,relatime - proc proc rw,subset=pid
/p4 rw,relatime - proc proc rw,hidepid=ptraceable
p0 ls1 1 self 2
p0 stat1 555 0
p0 cat1 rc=0 
p0 lsdir1 rc=0 
p0 selfstat rc=0 
p0 g5 1 rc=0 
p1 ls1 1 self 2
p1 stat1 555 0
p1 cat1 rc=1 /p1/1/comm: Operation not permitted
p1 lsdir1 rc=2 Operation not permitted
p1 selfstat rc=0 
p1 g5 1 rc=1 /p1/1/comm: Operation not permitted
p2 ls1 0 self 2
p2 stat1 stat: cannot statx '/p2/1': No such file or directory
p2 cat1 rc=1 /p2/1/comm: No such file or directory
p2 lsdir1 rc=2 No such file or directory
p2 selfstat rc=0 
p2 g5 1 rc=0 
p4 ls1 0 self 2
p4 stat1 stat: cannot statx '/p4/1': No such file or directory
p4 cat1 rc=1 /p4/1/comm: No such file or directory
p4 lsdir1 rc=2 No such file or directory
p4 selfstat rc=0 
p4 g5 0 rc=1 /p4/1/comm: No such file or directory
p3 root self thread-self 
p3 lookup rc=1 /p3/meminfo: No such file or directory rc=0 
rem 0 proc /p2 proc rw,relatime,gid=5 0 0
p2 after 1
rem0 0 proc /p0 proc rw,relatime,subset=pid 0 0
W
if diff /tmp/want /tmp/got; then echo "TEST PASS prochidepid"; else echo "FAIL: differs from Linux"; fi

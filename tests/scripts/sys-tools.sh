#!/bin/sh
# util-linux, procps-style and file tools whose output depends on the
# kernel: mount options, statfs, sparse files, locks, ACLs, limits,
# namespaces. Prints ABI lines compared against Linux (tests/compare-tools.sh).
# statfs leaves out the inode count: its default depends on the RAM size.
set -u
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
rc() { "$@" 2>&1; echo "rc=$?"; }
mkdir -p /st
mount -t tmpfs -o size=1m,mode=0710,uid=12,gid=34 tmpfs /st
echo "ABI findmnt $(findmnt -no FSTYPE,OPTIONS /st | tr -s ' ')"
echo "ABI mounts $(grep ' /st ' /proc/mounts)"
echo "ABI statf $(stat -fc '%T %s %S %b %a' /st)"
echo "ABI root $(stat -c '%a %u %g' /st)"
echo "ABI df $(df --output=fstype,size,used,avail /st | tail -1)"
dd if=/dev/zero of=/st/f bs=4k count=3 status=none
echo "ABI dd $(stat -c '%s %b %B' /st/f) $(du -k /st/f | cut -f1)"
truncate -s 64k /st/sparse
echo "ABI sparse $(stat -c '%s %b' /st/sparse) $(du -k /st/sparse | cut -f1) $(du -k --apparent-size /st/sparse | cut -f1)"
echo "ABI full $(rc dd if=/dev/zero of=/st/big bs=64k count=100 status=none | tr '\n' ' ')"
rm -f /st/big
mkfifo -m 600 /st/fifo
echo "ABI fifo $(stat -c '%F %a %s' /st/fifo)"
command -v mknod >/dev/null && mknod /st/null c 1 3 && echo "ABI mknod $(stat -c '%F %t %T' /st/null)"
echo "ABI remount $(rc mount -o remount,size=2m /st | tr '\n' ' ') $(findmnt -no OPTIONS /st)"
mkdir /st/b && mount --bind /st /st/b
echo "ABI bind $(findmnt -no FSTYPE,OPTIONS /st/b | tr -s ' ')"
mount -o remount,bind,ro /st/b
echo "ABI bindro $(findmnt -no OPTIONS /st/b) $(rc touch /st/b/x | tr '\n' ' ')"
umount /st/b
cd /st
exec 9>/st/lock
flock -n 9
echo "ABI flock $(rc flock -n /st/lock true | tr '\n' ' ')"
echo "ABI lslocks $(lslocks -no TYPE,MODE,M,START,END,PATH | grep /st/lock)"
exec 9>&-
cd /
echo "ABI umount-busy $(cd /st && rc umount /st | tr '\n' ' ')"
touch /st/acl
setfacl -m u:1000:rw,g:100:r /st/acl
echo "ABI getfacl $(getfacl -cn /st/acl | tr '\n' ' ')"
echo "ABI aclmode $(stat -c %a /st/acl)"
echo "ABI getconf $(getconf PAGESIZE) $(getconf CLK_TCK) $(getconf LONG_BIT)"
echo "ABI proc-stat $(stat -fc '%T' /proc) $(stat -fc '%T' /dev/pts)"
umount /st
echo "ABI gone $(rc findmnt /st | tr '\n' ' ')"
echo "TEST PASS sys-tools"

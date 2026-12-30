#!/bin/sh
# GNU coreutils on a size-limited tmpfs. Include hole handling, ownership,
# ACL preservation and error paths that must leave existing data intact.
set -eu
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
p=/usr/bin/
if [ -x /usr/bin/gnuls ]; then p=/usr/bin/gnu; fi
for tool in cp mv dd du df sync chgrp chmod mkdir mkfifo rm ln readlink stat touch truncate; do
    # Some GNU dd builds omit GNU from the first version line.
    "$p$tool" --version | grep -Eq 'GNU coreutils|^dd \(coreutils\)' || { echo "missing GNU $tool"; exit 1; }
done
fail() {
    if "$@" >/dev/null 2>&1; then echo "unexpected success: $*"; exit 1; else echo "$?"; fi
}
usage() {
    "${p}df" -B1 --output=size,used,avail . | tail -1 | awk '{print $1, $2, $3}'
}

umask 022
"${p}mkdir" /gnu-fs
mount -t tmpfs -o size=4m tmpfs /gnu-fs
cd /gnu-fs
printf 'start' >first
printf 'final' | "${p}dd" of=first bs=1 seek=1048576 conv=notrunc status=none
"${p}truncate" -s 2M first
"${p}sync" -d first
echo "ABI sparse $("${p}stat" -c '%s %b' first) $("${p}du" -B1 first | cut -f1) $(usage)"
"${p}cp" --sparse=always --reflink=never first copy
cmp first copy
"${p}ln" copy second
echo "ABI copy $("${p}stat" -c '%h %s %b' second) $("${p}du" -B1 --apparent-size second | cut -f1) $(usage)"
"${p}chgrp" 1234 second
"${p}chmod" 2750 second
setfacl -m u:1000:r-- second
"${p}touch" -d @1700000000.345678901 second
"${p}cp" -p --sparse=always --reflink=never second preserved
[ "$("${p}stat" -c %y second)" = "$("${p}stat" -c %y preserved)" ]
echo "ABI preserved $("${p}stat" -c '%g %a %Y' preserved) $(getfacl -cn preserved | tr '\n' ',')"
"${p}ln" -s first symlink
"${p}cp" -P symlink link-copy
[ "$("${p}readlink" link-copy)" = first ]
"${p}mkfifo" -m 0620 pipe
"${p}cp" -a pipe fifo-copy
echo "ABI special $("${p}stat" -c '%F %a' fifo-copy) $("${p}stat" -c '%F %s' link-copy)"
same=$(fail "${p}cp" copy second)
excl=$(fail "${p}dd" if=/dev/zero of=first count=1 conv=excl)
rename=$(fail "${p}mv" -T first .)
echo "ABI refused same=$same excl=$excl directory=$rename"
cmp first copy
"${p}rm" second copy first symlink link-copy preserved pipe fifo-copy
echo "ABI released $(usage)"
full=$(fail "${p}dd" if=/dev/zero of=large bs=4096 count=1025 status=none)
echo "ABI filled rc=$full $("${p}stat" -c '%s %b' large) $(usage)"
"${p}truncate" -s 0 large
echo "ABI truncated $(usage)"
echo "TEST PASS gnu-fs"

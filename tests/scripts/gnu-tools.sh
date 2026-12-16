#!/bin/sh
# Exercise GNU binaries even on distributions with another coreutils default.
set -eu
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
p=/usr/bin/
if [ -x /usr/bin/gnuls ]; then p=/usr/bin/gnu; fi
for cmd in id ls install cp ln mv chmod chown stat readlink realpath touch truncate sort cut sha256sum; do
    "$p$cmd" --version | grep -q 'GNU coreutils' || { echo "missing GNU $cmd"; exit 1; }
done

work=$(mktemp -d)
cd "$work"
printf '3:pear\n2:apple\n1:lime\n' > input
"${p}sort" -t: -nk1 input > sorted
"${p}cut" -d: -f2 sorted > names
"${p}install" -Dm640 names data/file
"${p}ln" data/file data/hard
"${p}ln" -s file data/soft
"${p}touch" -d @1700000001.123456789 data/file
"${p}cp" -a data copy
"${p}mv" copy renamed
[ "$("${p}readlink" renamed/soft)" = file ]
[ "$("${p}realpath" renamed/soft)" = "$work/renamed/file" ]
[ "$("${p}ls" -1 renamed)" = "$(printf 'file\nhard\nsoft')" ]
[ "$("${p}stat" -c %i renamed/file)" = "$("${p}stat" -c %i renamed/hard)" ]
[ "$("${p}stat" -c %i data/file)" != "$("${p}stat" -c %i renamed/file)" ]
echo "ABI copy $("${p}stat" -Lc '%a %h %s %Y' renamed/soft)"
"${p}chown" 1000:1001 renamed/file
"${p}chmod" u=rw,g=r,o= renamed/hard
echo "ABI owner $("${p}stat" -c '%u %g %a' renamed/file)"
echo "ABI hash $("${p}sha256sum" renamed/file)"
"${p}truncate" -s 1M renamed/file
[ "$("${p}stat" -c %s renamed/hard)" = 1048576 ]
"${p}truncate" -s 16 renamed/hard
cmp names renamed/file
echo "ABI uid $(setpriv --reuid=1000 --regid=1001 --clear-groups "${p}id" -u)"
echo "TEST PASS gnu-tools"

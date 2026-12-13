#!/bin/sh
# getfacl/setfacl, ls's '+', cp -a and tar --acls with POSIX ACLs on tmpfs.
set -e
fail() { echo "FAIL: $*"; exit 1; }
cd /tmp
mkdir acl && cd acl
echo data > f
chmod 600 f
setfacl -m u:nobody:r f
[ "$(getfacl -c f | grep . | tr '\n' ' ')" = "user::rw- user:nobody:r-- group::--- mask::r-- other::--- " ] || fail "getfacl: $(getfacl -c f)"
ls -l f | grep -q '^-rw-r-----+ ' || fail "ls: $(ls -l f)"
echo "setfacl ok"
# nobody can read through the ACL, not write.
su_nobody() { setpriv --reuid=65534 --regid=65534 --clear-groups "$@"; }
[ "$(su_nobody cat f)" = data ] || fail "nobody read"
su_nobody sh -c 'echo x >> f' 2>/dev/null && fail "nobody wrote"
chmod 600 f
su_nobody cat f 2>/dev/null && fail "mask --- still allowed"
[ "$(getfacl -c f | grep mask)" = "mask::---" ] || fail "chmod mask"
echo "enforce ok"
# Default ACL inherited by new files and directories.
mkdir d
setfacl -d -m u:nobody:rwx d
touch d/new
mkdir d/sub
getfacl -c d/new | grep -q "^user:nobody:rwx	#effective:rw-$" || fail "inherit: $(getfacl -c d/new)"
getfacl -c -d d/sub | grep -q "^user:nobody:rwx$" || fail "default inherit: $(getfacl -c -d d/sub)"
echo "default ok"
# Copies keep ACLs.
cp -a f f2
[ "$(getfacl -c f2)" = "$(getfacl -c f)" ] || fail "cp -a"
tar --acls -cf /tmp/a.tar f
mkdir x && tar --acls -xf /tmp/a.tar -C x
[ "$(getfacl -c x/f)" = "$(getfacl -c f)" ] || fail "tar --acls: $(getfacl -c x/f)"
echo "copy ok"
setfacl -b f
[ -z "$(getfacl -c -s f)" ] || fail "setfacl -b"
ls -l f | grep -q '^-rw------- ' || fail "ls after -b: $(ls -l f)"
echo "TEST PASS acltools"

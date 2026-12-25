#!/bin/sh
# Booted read-only from a disk ("ro"), as distributions do, then remounted.
fail() { echo "ROOT-FAIL $*"; exit 1; }
opts() { awk '$2 == "/" { print substr($4, 1, 2) }' /proc/mounts; }
[ "$(opts)" = ro ] || fail "$(cat /proc/mounts)"
touch /new 2>/dev/null && fail "written while ro"
mount -o remount,rw / || fail "remount rw"
[ "$(opts)" = rw ] || fail "still $(opts)"
echo written > /new || fail write
mount -o remount,noatime / || fail "remount noatime"
grep -q ' / ext4 rw,noatime' /proc/mounts || fail "$(cat /proc/mounts)"
exec 3>>/new
mount -o remount,ro / 2>/dev/null && fail "ro with a file open for writing"
exec 3>&-
echo deleted > /old
exec 4</old
rm /old
mount -o remount,ro / 2>/dev/null && fail "ro with a deleted file in use"
exec 4<&-
mount -o remount,ro / || fail "remount ro"
touch /new2 2>/dev/null && fail "written after ro"
[ "$(cat /new)" = written ] || fail content
echo "TEST PASS diskroot-ro"

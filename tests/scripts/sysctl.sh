#!/bin/sh
# /proc/sys as Linux 7.0 lays it out: the entries of fs, kernel and user and
# their subdirectories with modes, the values that do not depend on the
# machine, writes that take effect (pid_max and ns_last_pid, hostname, the
# link protections), and pids wrapping around at pid_max. Prints ABI lines
# compared against Linux (tests/compare-tools.sh).
set -u
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
# GNU dd names errno; uutils dd (Ubuntu 26.04's default) prints Rust's kind.
DD=dd; [ -x /usr/bin/gnudd ] && DD=gnudd; export DD
cd /proc/sys
for d in fs fs/epoll fs/fanotify fs/inotify fs/quota fs/verity kernel kernel/keys kernel/pty kernel/random kernel/seccomp user; do
    # binfmt_misc and fuse are left out: Lynux has neither.
    l=$(for f in "$d"/*; do
        case "${f##*/}" in binfmt_misc | fuse) continue ;; esac
        printf '%s:%s ' "${f##*/}" "$(stat -c %a "$f")"
    done)
    echo "ABI ls $d $l"
done
# Values sized from RAM, ids and versions differ between machines.
skip=' fs/file-max fs/file-nr fs/inode-nr fs/inode-state fs/dentry-state fs/epoll/max_user_watches fs/inotify/max_user_watches fs/fanotify/max_user_marks kernel/threads-max kernel/ns_last_pid kernel/osrelease kernel/version kernel/bootloader_type kernel/perf_event_paranoid kernel/random/boot_id kernel/random/uuid kernel/pty/nr kernel/tainted '
for f in fs/* fs/*/* kernel/* kernel/*/* user/*; do
    [ -f "$f" ] || continue
    case "$f" in fs/binfmt_misc/* | fs/fuse/* | fs/mqueue/* | user/max_*) continue ;; esac
    case "$skip" in *" $f "*) continue ;; esac
    [ -r "$f" ] || continue
    echo "ABI val $f $(tr '\t\n' '  ' < "$f")"
done
echo "ABI uuid $(sed 's/[0-9a-f]/x/g' kernel/random/uuid) $(sed 's/[0-9a-f]/x/g' kernel/random/boot_id)"
[ "$(cat kernel/random/boot_id)" = "$(cat kernel/random/boot_id)" ] && echo "ABI boot_id stable"
[ "$(cat kernel/random/uuid)" != "$(cat kernel/random/uuid)" ] && echo "ABI uuid fresh"
echo "ABI file-nr $(awk '{print NF, ($1 > 0), ($2 == 0), ($3 > 8191)}' fs/file-nr)"
echo "ABI user-ns $(awk -v t="$(cat kernel/threads-max)" '{print ($1 == int(t / 2))}' user/max_user_namespaces)"

# Writes.
rc() { "$@" 2>&1; echo "rc=$?"; }
echo "ABI pid_max-bad $(rc sh -c 'echo 300 > kernel/pid_max') $(rc sh -c 'echo 4194305 > kernel/pid_max')"
echo 400 > kernel/pid_max
echo 397 > kernel/ns_last_pid
a=$(sh -c 'echo $$'); b=$(sh -c 'echo $$'); c=$(sh -c 'echo $$')
echo "ABI wrap $a $b $([ "$c" -ge 300 ] && [ "$c" -lt 398 ] && echo in-range || echo "out:$c")"
echo 32768 > kernel/pid_max
echo "ABI last-pid-user $(rc setpriv --reuid=2000 --regid=2000 --clear-groups sh -c 'echo 500 | $DD of=/proc/sys/kernel/ns_last_pid status=none')"
echo "ABI last-pid-max $(rc sh -c 'echo 32768 > kernel/ns_last_pid') $(rc sh -c 'echo 32769 | $DD of=kernel/ns_last_pid status=none')"
sleep 30 & live=$!
echo $((live - 1)) > kernel/ns_last_pid
next=$(sh -c 'echo $$')
echo "ABI last-pid-skip $([ "$next" != "$live" ] && [ "$next" -gt "$live" ] && echo skipped || echo "reused $next")"
echo 0 > kernel/ns_last_pid
low=$(sh -c 'echo $$')
echo "ABI last-pid-zero $([ "$low" -gt 1 ] && echo not-init || echo "got $low")"
kill $live
echo "ABI hostname $(rc sh -c 'echo box1 > kernel/hostname') $(hostname) $(uname -n)"
echo "ABI nr_open $(rc sh -c 'echo 7 > fs/nr_open') $(cat fs/nr_open)"
echo "ABI acct $(rc sh -c 'echo 5 > kernel/acct') $(tr '\t' ' ' < kernel/acct)"
echo "ABI msgmax $(rc sh -c 'echo 4096 > kernel/msgmax') $(cat kernel/msgmax) $(rc sh -c 'echo x > kernel/msgmax')"
echo "ABI sem $(rc sh -c 'echo 250 32000 32 128 > kernel/sem') $(tr '\t' ' ' < kernel/sem) $(rc sh -c 'echo 1 2 > kernel/sem') $(tr '\t' ' ' < kernel/sem)"
echo "ABI shmmni $(rc sh -c 'echo 40000 > kernel/shmmni') $(cat kernel/shmmni)"
mkdir -m 1777 /tmp/sticky
echo hi > /tmp/target
ln -s /tmp/target /tmp/sticky/link
chown -h 1000:1000 /tmp/sticky/link
echo "ABI follow-protected $(rc setpriv --reuid=2000 --regid=2000 --clear-groups cat /tmp/sticky/link)"
echo 0 > fs/protected_symlinks
echo "ABI follow-open $(rc setpriv --reuid=2000 --regid=2000 --clear-groups cat /tmp/sticky/link)"
echo "ABI protected-bad $(rc sh -c 'echo 2 > fs/protected_symlinks')"
echo "TEST PASS sysctl"

#!/bin/sh
# OpenSSH end to end over loopback: sshd (privilege separation with its
# chroot and sandbox), key login, a command, a pty session, scp and sftp.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C HOME=/root
fail() { echo "FAIL: $*"; [ -f /tmp/sshd.log ] && cat /tmp/sshd.log; exit 1; }
mount -t proc proc /proc 2>/dev/null
mount -t devpts devpts /dev/pts 2>/dev/null || { mkdir -p /dev/pts && mount -t devpts devpts /dev/pts; }
grep -q '^sshd:' /etc/passwd || echo 'sshd:x:100:65534::/run/sshd:/usr/sbin/nologin' >> /etc/passwd
mkdir -p /run/sshd /etc/ssh /root/.ssh && chmod 755 /run/sshd && chmod 700 /root/.ssh
ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/host_key || fail "host key"
ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519 || fail "user key"
cp /root/.ssh/id_ed25519.pub /root/.ssh/authorized_keys
cat > /etc/ssh/test_config <<CFG
Port 2222
ListenAddress 127.0.0.1
HostKey /etc/ssh/host_key
PidFile /run/sshd.pid
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
Subsystem sftp internal-sftp
CFG
/usr/sbin/sshd -t -f /etc/ssh/test_config || fail "config"
/usr/sbin/sshd -f /etc/ssh/test_config -E /tmp/sshd.log || fail "start"
SSH="ssh -p 2222 -i /root/.ssh/id_ed25519 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes"
for i in 1 2 3 4 5 6 7 8 9 10; do $SSH root@127.0.0.1 true 2>/dev/null && break; sleep 0.5; done
out=$($SSH root@127.0.0.1 'echo "hello $(id -un) $SSH_CONNECTION"' </dev/null) || fail "command"
case $out in "hello root 127.0.0.1 "*" 127.0.0.1 2222") ;; *) fail "command output: $out" ;; esac
echo "ssh ok"
# A pty session: a terminal on the far side, and the exit status back.
out=$($SSH -tt root@127.0.0.1 'tty; stty size; exit 3' </dev/null)
st=$?
[ $st = 3 ] || fail "pty status $st"
echo "$out" | grep -q '^/dev/pts/[0-9]' || fail "pty: $out"
echo "pty ok"
head -c 300000 /dev/urandom > /tmp/blob
scp -q -P 2222 -i /root/.ssh/id_ed25519 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes /tmp/blob root@127.0.0.1:/tmp/blob.scp || fail scp
cmp /tmp/blob /tmp/blob.scp || fail "scp content"
printf 'put /tmp/blob /tmp/blob.sftp\nls -l /tmp/blob.sftp\n' | sftp -q -P 2222 -i /root/.ssh/id_ed25519 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes root@127.0.0.1 >/tmp/sftp.out 2>&1 || fail "sftp $(cat /tmp/sftp.out)"
cmp /tmp/blob /tmp/blob.sftp || fail "sftp content"
echo "scp ok"
# No sandbox or privsep errors in the server log.
grep -iE 'fatal|sandbox|seccomp' /tmp/sshd.log && fail "sshd log"
kill "$(cat /run/sshd.pid)"
echo "TEST PASS sshd"

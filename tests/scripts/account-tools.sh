#!/bin/sh
# Account tools from shadow on a real password database: groupadd, useradd
# (with a home from /etc/skel), chpasswd, passwd, chage, usermod, gpasswd,
# chfn, su, newgrp, pwck/grpck and the removals, plus their refusals for
# an unprivileged user. Changes only this disposable guest's account files.
# ABI lines are compared with Linux by tests/compare-tools.sh.
set -eu
# Nothing may wait for a password on the console.
exec < /dev/null
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
mkdir -p /home
as_alice() { setpriv --reuid=2001 --regid=2000 --init-groups "$@"; }
rc() { "$@" > /tmp/acct.log 2>&1 && echo 0 || echo $?; }

groupadd -g 2000 staff2
groupadd -g 2002 extra
useradd -m -u 2001 -g staff2 -s /bin/sh -c "Test User" alice
echo "ABI passwd $(grep '^alice:' /etc/passwd)"
echo "ABI home $(stat -c '%a %u %g' /home/alice) $(ls -A /home/alice | tr '\n' ' ')"
echo "ABI skel $(stat -c '%a %u %g %s' /home/alice/.profile)"
echo "ABI id $(id alice)"
echo "ABI shadow mode $(stat -c '%a' /etc/shadow) $(grep -c '^alice:!' /etc/shadow)"

echo 'alice:Secret-pass1' | chpasswd
echo "ABI hash $(grep '^alice:' /etc/shadow | cut -d: -f2 | cut -c1-3)"
echo "ABI status $(passwd -S alice | cut -d' ' -f1,2,4-)"
chage -m 1 -M 90 -W 5 -E 2030-01-01 alice
echo "ABI chage $(grep '^alice:' /etc/shadow | cut -d: -f4-)"
passwd -l alice > /dev/null
echo "ABI locked $(passwd -S alice | cut -d' ' -f2)"
passwd -u alice > /dev/null
echo "ABI unlocked $(passwd -S alice | cut -d' ' -f2)"

usermod -aG extra -c "Renamed User" alice
echo "ABI groups $(id -nG alice)"
gpasswd -d alice extra > /dev/null
echo "ABI after gpasswd -d $(id -nG alice)"
gpasswd -a alice extra > /dev/null
chfn -r 42 alice
echo "ABI gecos $(grep '^alice:' /etc/passwd | cut -d: -f5)"

# su from root needs no password (pam_rootok); the shell runs as alice.
echo "ABI su $(su -s /bin/sh -c 'id -u; id -g; id -G' alice < /dev/null | tr '\n' ' ')"
echo "ABI su env $(su - alice -s /bin/sh -c 'echo $HOME $USER $SHELL; pwd' < /dev/null | tr '\n' ' ')"
# newgrp (setuid root) for a member: a shell with that primary group.
echo "ABI newgrp $(echo 'id -g; id -G' | as_alice newgrp extra | tr '\n' ' ')"

# Unprivileged: refused, with each tool's exit status.
echo "ABI user useradd $(rc as_alice useradd bob)"
echo "ABI user groupadd $(rc as_alice groupadd nope)"
echo "ABI user chage $(rc as_alice chage -M 10 alice)"
echo "ABI user passwd root $(rc as_alice passwd -d root)"
echo "ABI user chfn root $(rc as_alice chfn -r 1 root)"
echo "ABI user su root $(rc as_alice su -c true root < /dev/null)"
# newgrp asks for the group password on /dev/tty, so run it in a new
# session without a controlling terminal: it then reads stdin and fails.
echo "ABI user newgrp root $(echo true | rc setsid -w setpriv --reuid=2001 --regid=2000 --init-groups newgrp root)"
echo "ABI user chpasswd $(echo 'alice:x' | rc as_alice chpasswd)"
# The password database is unchanged by the refusals.
echo "ABI root intact $(grep -c '^root:\*:' /etc/shadow)"

# Failure paths as root.
echo "ABI dup useradd $(rc useradd -u 2001 -o alice)"
echo "ABI dup groupadd $(rc groupadd -g 2000 staff2)"
echo "ABI bad usermod $(rc usermod -g nosuch alice)"
echo "ABI pwck $(rc pwck -r) grpck $(rc grpck -r)"

groupmod -n extra2 extra
echo "ABI groupmod $(grep "^extra2:" /etc/group) $(grep -c "^extra2:" /etc/gshadow)"
userdel -r alice
echo "ABI userdel $(grep -c alice /etc/passwd /etc/shadow /etc/group /etc/gshadow | tr '\n' ' ')$([ -e /home/alice ] && echo home || echo nohome)"
groupdel extra2
groupdel staff2
echo "TEST PASS account-tools"

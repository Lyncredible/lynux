#!/bin/sh
# chsh in the image: the binary, its PAM stack and the setuid bit all work.
# This script modifies only a disposable test guest's account database.
set -eu
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
[ -f /tests/chsh.sh ] && [ -f /tests/perm ] || exit 1
[ -e /usr/bin/chsh ] || { echo "FAIL: chsh missing from the image"; exit 1; }
[ "$(stat -c %a /usr/bin/chsh)" = 4755 ] || { echo "FAIL: chsh lost its setuid bit"; exit 1; }
grep -q '^root:.*:/bin/zsh$' /etc/passwd || { echo "FAIL: unexpected root shell in /etc/passwd"; exit 1; }
chsh -s /bin/bash
grep -q '^root:.*:/bin/bash$' /etc/passwd || { echo "FAIL: chsh did not change the shell"; exit 1; }
chsh -s /bin/zsh
grep -q '^root:.*:/bin/zsh$' /etc/passwd || { echo "FAIL: shell not restored"; exit 1; }
echo 'ABI root zsh bash zsh'

# Check that the real UID still governs whose account can be changed.
echo 'shelltest:x:1000:1000:Shell Test:/tmp:/bin/bash' >> /etc/passwd
echo 'shelltest:x:1000:' >> /etc/group
as_user() {
    setpriv --reuid=1000 --regid=1000 --clear-groups "$@"
}
denied() {
    if as_user "$@" > /tmp/chsh.log 2>&1; then
        echo "FAIL: permitted $*"
        exit 1
    else
        echo "ABI denied $* rc=$?"
    fi
    grep -q '^root:.*:/bin/zsh$' /etc/passwd
    grep -q '^shelltest:.*:/bin/bash$' /etc/passwd
}
denied chsh -s /bin/bash root
denied chsh -s /bin/cat
denied setpriv --no-new-privs chsh -s /bin/zsh
as_user chsh -s /bin/zsh
grep -q '^shelltest:.*:/bin/zsh$' /etc/passwd
as_user chsh -s /bin/bash
grep -q '^shelltest:.*:/bin/bash$' /etc/passwd
echo "ABI user bash zsh bash"
echo "TEST PASS chsh"

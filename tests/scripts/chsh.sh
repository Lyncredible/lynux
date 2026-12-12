#!/bin/sh
# chsh in the image: the binary, its PAM stack and the setuid bit all work.
# Root changes the login shell through pam_rootok; the /etc/passwd write is
# verified directly. (The non-root elevation path needs the kernel's
# setuid-on-exec; the perm suite covers that side.)
set -e
export LANG=C.UTF-8
[ -e /usr/bin/chsh ] || { echo "FAIL: chsh missing from the image"; exit 1; }
[ "$(stat -c %a /usr/bin/chsh)" = 4755 ] || { echo "FAIL: chsh lost its setuid bit"; exit 1; }
grep -q '^root:.*:/bin/zsh$' /etc/passwd || { echo "FAIL: unexpected root shell in /etc/passwd"; exit 1; }
chsh -s /bin/bash
grep -q '^root:.*:/bin/bash$' /etc/passwd || { echo "FAIL: chsh did not change the shell"; exit 1; }
chsh -s /bin/zsh
grep -q '^root:.*:/bin/zsh$' /etc/passwd || { echo "FAIL: shell not restored"; exit 1; }
echo "TEST PASS chsh"
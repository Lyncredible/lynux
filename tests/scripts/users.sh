#!/bin/sh
# Unprivileged-user workloads: setpriv drops to uid 1000 and ordinary tools
# run under file permissions.
set -e
export LANG=C.UTF-8
mkdir -p /tmp/home /tmp/locked
chown 1000:1000 /tmp/home
chmod 700 /tmp/locked
echo root-only > /tmp/rootfile
chmod 600 /tmp/rootfile
setpriv --reuid=1000 --regid=1000 --clear-groups env HOME=/tmp/home PATH="$PATH" sh -c '
set -e
deny() { if "$@" 2>/dev/null; then echo "allowed: $*"; exit 1; fi; }
test "$(id -u):$(id -g)" = 1000:1000
cd "$HOME"
deny cat /tmp/rootfile
deny sh -c "echo x >> /etc/passwd"
deny ls /tmp/locked
deny rm -f /tmp/rootfile
deny mkdir /etc/new
deny chmod 666 /etc/passwd
touch mine
test "$(stat -c %u:%g mine)" = 1000:1000
echo "dac ok"
git init -q repo
cd repo
echo hi > f
git add f
git -c user.name=u -c user.email=u@example.com commit -qm init
git log --oneline | grep -q init
cd ..
echo "git ok"
printf "#include <stdio.h>\nint main(void) { puts(\"cc ok\"); return 0; }\n" > t.c
gcc -o t t.c
./t
python3 - <<PY
import os, pathlib
assert not os.access("/etc/passwd", os.W_OK)
assert os.access("/etc/passwd", os.R_OK)
try:
    pathlib.Path("/tmp/rootfile").read_text()
    raise SystemExit("read a root-only file")
except PermissionError:
    pass
print("python ok")
PY
'
test "$(cat /tmp/rootfile)" = root-only
echo "TEST PASS users"

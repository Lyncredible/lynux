#!/bin/sh
# Terminal workloads that need no new kernel features (extra rootfs).
set -e
export HOME=/root LANG=C.UTF-8
cd /tmp
python3 -c 'import json, sqlite3, hashlib, threading, subprocess
print("py", json.dumps({"k": hashlib.sha256(b"x").hexdigest()[:8]}), subprocess.check_output(["echo", "sub"]).decode().strip())'
printf '#include <stdio.h>\n#include <math.h>\nint main(){printf("cc %%d %%.0f\\n", 6*7, sqrt(81.0));}\n' > h.c
printf 'h: h.c\n\tgcc -O2 -o h h.c -lm\n' > Makefile
make -s
[ "$(./h)" = "cc 42 9" ]
printf 'a\nb\n' > f.txt
vim -Nes -c '%s/a/A/' -c wq f.txt
[ "$(head -1 f.txt)" = A ]
[ "$(sqlite3 :memory: 'create table t(x); insert into t values(1),(2); select sum(x) from t;')" = 3 ]
[ "$(perl -e 'print 6*7')" = 42 ]
file /bin/sh | grep -q 'symbolic link'
ssh-keygen -q -t ed25519 -N '' -f /tmp/k
[ -s /tmp/k.pub ]
# Timers: python's timerfd with selectors (epoll), plus coreutils timeout.
python3 - <<'EOF'
import os, selectors, time
fd = os.timerfd_create(time.CLOCK_MONOTONIC, flags=os.TFD_NONBLOCK)
os.timerfd_settime_ns(fd, initial=30_000_000, interval=30_000_000)
sel = selectors.DefaultSelector()
sel.register(fd, selectors.EVENT_READ)
n, t = 0, time.monotonic()
while n < 5:
    for _ in sel.select(1):
        n += int.from_bytes(os.read(fd, 8), "little")
assert 0.12 < time.monotonic() - t < 0.5, time.monotonic() - t
print("timerfd", n >= 5)
EOF
st=0; timeout 0.3 sleep 5 || st=$?
[ "$st" = 124 ]
echo "TEST PASS workloads"

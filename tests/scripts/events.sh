#!/bin/sh
# Event-loop workloads: asyncio (epoll) servers/clients, subprocesses.
set -e
export HOME=/root LANG=C.UTF-8
cd /tmp
python3 - <<'PY'
import asyncio, selectors
assert selectors.DefaultSelector is selectors.EpollSelector, selectors.DefaultSelector
async def handle(r, w):
    while data := await r.readline():
        w.write(data.upper())
        await w.drain()
    w.close()
async def client(port, i):
    r, w = await asyncio.open_connection("127.0.0.1", port)
    for k in range(20):
        w.write(b"m%d-%d\n" % (i, k))
        await w.drain()
        assert await r.readline() == b"M%d-%d\n" % (i, k)
    w.close()
    await w.wait_closed()
async def main():
    srv = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    await asyncio.wait_for(asyncio.gather(*(client(port, i) for i in range(16))), 30)
    p = await asyncio.create_subprocess_exec("sh", "-c", "echo sub; exit 3", stdout=asyncio.subprocess.PIPE)
    out, _ = await p.communicate()
    assert out == b"sub\n" and p.returncode == 3, (out, p.returncode)
    srv.close()
    await srv.wait_closed()
    print("asyncio ok")
asyncio.run(main())
PY
# tail -f (inotify): appended lines show up; tail -F follows a rotated log.
: > log
tail -f log > out &
tp=$!
sleep 0.5
echo line1 >> log
echo line2 >> log
for i in $(seq 50); do grep -q line2 out && break; sleep 0.1; done
kill $tp
[ "$(cat out)" = "$(printf 'line1\nline2')" ]
: > rot
tail -F rot > out2 2>/dev/null &
tp=$!
sleep 0.5
echo before >> rot
mv rot rot.1
echo after > rot
for i in $(seq 50); do grep -q after out2 && break; sleep 0.1; done
kill $tp
grep -q before out2 && grep -q after out2
echo "tail ok"
# tar (openat2): archive /etc and extract it back identically.
tar czf etc.tgz -C / etc
mkdir -p ex && tar xzf etc.tgz -C ex
diff -r /etc ex/etc
echo "tar ok"
# pidfd + waitid from Python.
python3 - <<'PY'
import os, select, signal, subprocess
p = subprocess.Popen(["sleep", "30"])
fd = os.pidfd_open(p.pid)
assert select.select([fd], [], [], 0)[0] == []
signal.pidfd_send_signal(fd, signal.SIGTERM)
assert select.select([fd], [], [], 5)[0] == [fd]
r = os.waitid(os.P_PIDFD, fd, os.WEXITED)
assert r.si_pid == p.pid and r.si_code == os.CLD_KILLED and r.si_status == signal.SIGTERM, r
print("pidfd ok")
PY
echo "TEST PASS events"

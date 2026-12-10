#!/bin/sh
# System V IPC through util-linux: ipcmk, ipcs, ipcrm; python's
# multiprocessing shared memory alongside.
set -e
export LANG=C.UTF-8 PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fail() { echo "FAIL: $*"; exit 1; }
shm=$(ipcmk -M 65536 -p 0640 | awk '{print $NF}')
sem=$(ipcmk -S 4 | awk '{print $NF}')
msq=$(ipcmk -Q | awk '{print $NF}')
[ -n "$shm" ] && [ -n "$sem" ] && [ -n "$msq" ] || fail "ipcmk: $shm $sem $msq"
ipcs -m | grep -Eq "^0x[0-9a-f]+ +$shm +root +640 +65536 +0" || { ipcs -m; fail "ipcs -m"; }
ipcs -s | grep -Eq "^0x[0-9a-f]+ +$sem +root +644 +4" || { ipcs -s; fail "ipcs -s"; }
ipcs -q | grep -Eq "^0x[0-9a-f]+ +$msq +root +644 +0 +0" || { ipcs -q; fail "ipcs -q"; }
ipcs -m -i "$shm" | grep -q "bytes=65536" || fail "ipcs -i"
ipcs -l | grep -Eq "max number of segments = 4096" || { ipcs -l; fail "ipcs -l"; }
ipcs -u | grep -q "segments allocated 1" || { ipcs -u; fail "ipcs -u"; }
echo "ipcs ok"
ipcrm -m "$shm" -s "$sem" -q "$msq"
[ "$(ipcs -m | grep -c "^0x")" = 0 ] || fail "ipcrm"
[ "$(ipcs -s -q | grep -c "^0x")" = 0 ] || fail "ipcrm sem/msg"
echo "ipcrm ok"
# A file, not stdin: forkserver (3.14's default) re-imports the main module.
cat > /tmp/shm.py <<'PY'
import sys
from multiprocessing import Process, shared_memory
def child(name):
    s = shared_memory.SharedMemory(name=name)
    s.buf[:5] = b"hello"
    s.close()
if __name__ == "__main__":
    s = shared_memory.SharedMemory(create=True, size=4096)
    p = Process(target=child, args=(s.name,))
    p.start(); p.join()
    ok = bytes(s.buf[:5]) == b"hello" and p.exitcode == 0
    s.close(); s.unlink()
    sys.exit(0 if ok else 1)
PY
python3 /tmp/shm.py
echo "python shm ok"
# POSIX message queues: util-linux, the mqueue filesystem, and a python
# producer/consumer over libc's mq_* calls.
mkdir -p /dev/mqueue
mount -t mqueue mqueue /dev/mqueue
# util-linux before 2.40 has no POSIX IPC in ipcmk/ipcrm: create through
# the filesystem instead.
posix=$(ipcmk --help 2>&1 | grep -c posix-mqueue || true)
if [ "$posix" -gt 0 ]; then
  ipcmk -q -n /work -p 0600 >/dev/null || fail "ipcmk -q"
else
  : > /dev/mqueue/work || fail "create via mqueue fs"
fi
[ -f /dev/mqueue/work ] || fail "mqueue fs"
grep -q '^QSIZE:0 ' /dev/mqueue/work || fail "QSIZE $(cat /dev/mqueue/work)"
grep -q ' /dev/mqueue mqueue ' /proc/mounts || fail "mounts"
cat > /tmp/mq.py <<'PY'
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.mq_open.restype = ctypes.c_int
libc.mq_receive.restype = ctypes.c_ssize_t
q = libc.mq_open(b"/work", os.O_RDWR)
assert q >= 0, os.strerror(ctypes.get_errno())
pid = os.fork()
if pid == 0:
    for i, p in ((1, 1), (2, 5), (3, 3)):
        assert libc.mq_send(q, b"job%d" % i, 4, p) == 0
    os._exit(0)
os.waitpid(pid, 0)
got = []
buf = ctypes.create_string_buffer(8192)
prio = ctypes.c_uint()
for _ in range(3):
    n = libc.mq_receive(q, buf, 8192, ctypes.byref(prio))
    got.append((buf.raw[:n].decode(), prio.value))
sys.exit(0 if got == [("job2", 5), ("job3", 3), ("job1", 1)] else print(got) or 1)
PY
python3 /tmp/mq.py || fail "python mq"
if [ "$posix" -gt 0 ]; then
  ipcrm --posix-mqueue /work || fail "ipcrm --posix-mqueue"
else
  rm /dev/mqueue/work || fail "rm via mqueue fs"
fi
[ ! -e /dev/mqueue/work ] || fail "ipcrm mq"
echo "mqueue ok"
echo "TEST PASS ipc"

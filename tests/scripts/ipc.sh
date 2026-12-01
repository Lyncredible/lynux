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
echo "TEST PASS ipc"

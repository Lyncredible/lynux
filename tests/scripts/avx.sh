#!/bin/sh
# AVX (XSAVE state): glibc's x86-64-v3 paths, programs built for it run
# side by side, and gdb sees ymm registers (when present).
set -e
export LANG=C.UTF-8 PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/tmp
cd /tmp
/lib64/ld-linux-x86-64.so.2 --help | grep -q 'x86-64-v3 (supported, searched)'
cat > vec.c <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sched.h>
#define N 4096
float a[N], b[N];
int main(int argc, char **argv) {
    int seed = argc > 1 ? atoi(argv[1]) : 1;
    unsigned long sum = 0;
    char *s = malloc(1 << 20), *d = malloc(1 << 20);
    for (int r = 0; r < 300; r++) {
        for (int i = 0; i < N; i++) {
            a[i] = (i % 97) * 0.5f + seed;
            b[i] = (i % 13) - r;
        }
        float dot = 0;
        for (int i = 0; i < N; i++)
            dot += a[i] * b[i];
        memset(s, 'a' + r % 26, (1 << 20) - 1);
        s[(1 << 20) - 1] = 0;
        memcpy(d, s, 1 << 20);
        sum += (unsigned long)dot + strlen(d) + (unsigned char)d[r];
        sched_yield();
    }
    printf("%d %lu\n", seed, sum);
    return 0;
}
EOF
gcc -O0 -o vec0 vec.c
gcc -O3 -march=x86-64-v3 -o vec3 vec.c
objdump -d vec3 | grep -q ymm
for i in 1 2 3 4; do ./vec3 $i > v3.$i & done
wait
for i in 1 2 3 4; do [ "$(./vec0 $i)" = "$(cat v3.$i)" ]; done
grep -qw avx2 /proc/cpuinfo
lscpu | grep -q "Flags:.* avx2"
echo "vector ok"
# On failure: what gdb said, the core's notes, and the CPU (the XSAVE
# layout differs between CPU models).
diag() {
    cat out.txt; ls -l core
    readelf -n core 2>&1
    if [ -f core.txt ]; then cat core.txt; fi
    grep -m1 "model name" /proc/cpuinfo
    grep -m1 -owE "avx512f|pku|ospke|xsaves" /proc/cpuinfo | sort -u | tr '\n' ' '; echo
}
if command -v gdb > /dev/null; then
    cat > y.c <<'EOF'
int main(void) {
    __asm__ volatile("vpcmpeqd %%ymm3, %%ymm3, %%ymm3" ::: "xmm3");
    return 0;
}
EOF
    gcc -g -o y y.c
    timeout 60 gdb -nx -q -batch -ex 'break 4' -ex run -ex 'p $ymm3.v8_int32' -ex 'set var $ymm3.v8_int32[7] = 5' -ex 'p $ymm3.v8_int32[7]' ./y > out.txt 2>&1
    grep -q '{-1, -1, -1, -1, -1, -1, -1, -1}' out.txt || { cat out.txt; exit 1; }
    grep -q '^\$2 = 5$' out.txt || { cat out.txt; exit 1; }
    # From a core dump too (NT_X86_XSTATE).
    printf 'int main(void){__asm__ volatile("vpcmpeqd %%%%ymm3,%%%%ymm3,%%%%ymm3":::"xmm3");*(volatile int*)0=0;}\n' > yc.c
    gcc -g -o yc yc.c
    ulimit -c unlimited
    echo core > /proc/sys/kernel/core_pattern
    rm -f core
    ./yc || true
    # Verify the core directly first: NT_X86_XSTATE must hold ymm3 (all
    # ones after vpcmpeqd), at the AVX offset from NT_X86_XSAVE_LAYOUT.
    # gdb <= 17 instead guesses the layout from (xcr0, area size) with a
    # five-case table (i387_guess_xsave_layout) that has no case for a
    # 2432-byte AVX-512 area without PKRU (e.g. a hypervisor masking PKU),
    # so on such runners gdb cannot read ymm from the core at all --
    # Linux's core fares the same. There the direct check replaces gdb's.
    cat > checkcore.py <<'PYEOF'
import struct, sys
b = open(sys.argv[1], "rb").read()
assert b[:4] == b"\x7fELF" and b[4] == 2
phoff, = struct.unpack_from("<Q", b, 32)
phentsize, phnum = struct.unpack_from("<HH", b, 54)
notes = b""
for i in range(phnum):
    t, _, off, _, _, sz, _, _ = struct.unpack_from("<IIQQQQQQ", b, phoff + i * phentsize)
    if t == 4:
        notes = b[off:off + sz]
xstate, layout, off = None, {}, 0
while off + 12 <= len(notes):
    namesz, descsz, typ = struct.unpack_from("<III", notes, off)
    descoff = off + 12 + ((namesz + 3) & ~3)
    desc = notes[descoff:descoff + descsz]
    if typ == 0x202:
        xstate = desc
    elif typ == 0x205:
        for j in range(0, len(desc) - 15, 16):
            f, s, o, _ = struct.unpack_from("<IIII", desc, j)
            layout[f] = (s, o)
    off = descoff + ((descsz + 3) & ~3)
assert xstate is not None and len(xstate) >= 832, "no NT_X86_XSTATE"
xcr0, = struct.unpack_from("<Q", xstate, 464)
avx_off = layout.get(2, (256, 576))[1]
assert xcr0 & 0x4, "no AVX in core xcr0 %#x" % xcr0
for f in layout:
    assert f < 2 or xcr0 >> f & 1, "layout feature %d not in xcr0 %#x" % (f, xcr0)
assert xstate[208:224] == b"\xff" * 16, "xmm3 low half not all ones"
assert xstate[avx_off + 48:avx_off + 64] == b"\xff" * 16, "ymm3 high half not all ones"
size = len(xstate)
pkru, avx512 = xcr0 >> 9 & 1, (xcr0 & 0xe0) == 0xe0
mpx, avx = (xcr0 & 0x18) == 0x18, xcr0 >> 2 & 1
guessable = ((pkru and size in (2696, 2440)) or (avx512 and size == 2688)
             or (mpx and size == 1088) or (avx and size == 832))
print("xstate size=%d xcr0=%#x avx_off=%d" % (size, xcr0, avx_off))
print("guessable=%d" % guessable)
PYEOF
    python3 checkcore.py core > core.txt 2>&1 || { diag; exit 1; }
    cat core.txt
    timeout 60 gdb -nx -q -batch -ex 'p $ymm3.v8_int32' ./yc core > out.txt 2>&1 || true
    if grep -q '{-1, -1, -1, -1, -1, -1, -1, -1}' out.txt; then
        echo "gdb ymm ok"
    elif grep -q '^guessable=1$' core.txt; then
        diag; exit 1
    else
        echo "gdb core ymm skipped (layout not guessable by gdb; core verified above)"
    fi
fi
echo "TEST PASS avx"

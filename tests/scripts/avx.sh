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
    readelf -n core 2>&1 | grep -iE "NT_|xstate" | sort | uniq -c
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
    # gdb picks a Linux core's XSAVE layout by the note's size alone. Areas
    # of other sizes (AVX-512 without PKRU on AMD) defeat it on Linux too.
    sz=$(readelf -n core | awk '/NT_X86_XSTATE/ {print $2}')
    case $sz in
    ""|0x00000340|0x00000440|0x00000a80|0x00000a88|0x00000988) ;;
    *) echo "gdb core: skipped, XSAVE area $sz unknown to gdb"; echo "TEST PASS avx"; exit 0 ;;
    esac
    timeout 60 gdb -nx -q -batch -ex 'p $ymm3.v8_int32' ./yc core > out.txt 2>&1 || { echo "gdb core: $?"; diag; exit 1; }
    grep -q '{-1, -1, -1, -1, -1, -1, -1, -1}' out.txt || { diag; exit 1; }
    echo "gdb ymm ok"
fi
echo "TEST PASS avx"

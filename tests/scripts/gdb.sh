#!/bin/sh
# gdb: breakpoints, stepping, watchpoints, registers, threads and attach on a
# program built in the guest.
set -e
export LANG=C.UTF-8 PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/tmp
cd /tmp
cat > dbg.c <<'EOF'
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>
int counter;
double scale = 1.5;
int square(int x) { return x * x; }
void *worker(void *arg) { return (void *)(long)square((int)(long)arg); }
int main(int argc, char **argv) {
    double acc = 0;
    for (int i = 0; i < 5; i++) {
        counter += square(i);
        acc += i * scale;
    }
    printf("counter=%d acc=%g\n", counter, acc);
    if (argc > 1) {
        pthread_t t;
        void *r;
        pthread_create(&t, 0, worker, (void *)7L);
        pthread_join(t, &r);
        printf("worker=%ld\n", (long)r);
    }
    if (argc > 2)
        for (;;)
            pause();
    return 0;
}
EOF
gcc -g -O0 -pthread -o dbg dbg.c
G="timeout 60 gdb -nx -q -batch"
# Fails with gdb's output when $2 (an ERE) is missing from it.
expect() {
    if ! grep -Eq "$2" out.txt; then
        echo "FAIL: $1: no /$2/ in:"
        cat out.txt
        exit 1
    fi
}
$G -ex 'break square' -ex run -ex bt -ex finish -ex 'p $' -ex continue -ex 'info args' ./dbg > out.txt 2>&1
expect break "Breakpoint 1, square \(x=0\) at dbg.c:6"
expect bt "#1 .* in main \(argc=1, argv=.*\) at dbg.c:11"
expect finish "Value returned is \\\$1 = 0"
expect continue "x = 1"
echo "breakpoints ok"
$G -ex 'break 10' -ex run -ex next -ex step -ex stepi -ex 'p $pc' -ex 'info registers rip' ./dbg > out.txt 2>&1
expect step "^square \(x=0\) at dbg.c:6"
expect stepi "<square\+[0-9]+>"
$G -ex 'break 14' -ex run -ex 'p acc' -ex 'p scale * 2' -ex 'set var acc = 100.25' -ex 'p acc' -ex 'p $xmm0.v2_double[0] >= 0' ./dbg > out.txt 2>&1
expect read '\$1 = 15$'
expect float '\$2 = 3$'
expect write '\$3 = 100.25$'
expect xmm '\$4 = 1$'
echo "stepping ok"
$G -ex 'break main' -ex run -ex 'watch counter' -ex continue -ex continue ./dbg > out.txt 2>&1
expect hw "Hardware watchpoint 2: counter"
expect hw-old "Old value = 1"
expect hw-new "New value = 5"
$G -ex 'set can-use-hw-watchpoints 0' -ex 'break main' -ex run -ex 'watch counter' -ex continue -ex continue ./dbg > out.txt 2>&1
expect sw "^Watchpoint 2: counter"
expect sw-new "New value = 5"
$G -ex 'break main' -ex run -ex 'hbreak square' -ex continue -ex 'info args' ./dbg > out.txt 2>&1
expect hbreak "^Breakpoint 2, square \(x=0\) at dbg.c:6"
echo "watchpoints ok"
$G -ex 'break worker' -ex 'run 1' -ex 'info threads' -ex 'thread 1' -ex continue ./dbg > out.txt 2>&1
expect thread-hit "Thread .* hit Breakpoint 1, worker \(arg=0x7\)"
expect threads "^\* 2 +Thread .* worker \(arg=0x7\)"
expect join "worker=49"
echo "threads ok"
./dbg 1 2 > /dev/null &
pid=$!
sleep 1
$G -p $pid -ex bt -ex detach > out.txt 2>&1
kill $pid
expect attach "in main \(argc=3, argv=.*\) at dbg.c:[0-9]+"
expect detach "Inferior 1 \(process $pid\) detached"
echo "attach ok"
# Post-mortem: a core dump of a crashed two-thread program.
cat > crash.c <<'EOF'
#include <pthread.h>
#include <unistd.h>
long total = 1234; volatile int in;
void *idle(void *a) { for (in = 1;;) pause(); }
int deep(int *p, int v) { return *p + v; }
int main(void) {
    pthread_t t;
    pthread_create(&t, 0, idle, 0);
    while (!in || usleep(10000)) usleep(1000);
    return deep(0, 42);
}
EOF
gcc -g -O0 -pthread -o crash crash.c
ulimit -c unlimited
echo core > /proc/sys/kernel/core_pattern
rm -f core
st=0
./crash || st=$?
[ "$st" = 139 ] && [ -s core ] || { echo "FAIL: crash status $st"; ls -l; exit 1; }
$G -ex bt -ex 'info threads' -ex 'p total' -ex 'p v' -ex 'info sharedlibrary' -ex 'thread 2' -ex bt ./crash core > out.txt 2>&1
expect signal "terminated with signal SIGSEGV, Segmentation fault"
expect frame "^#0 .*deep \(p=0x0, v=42\) at crash.c:5"
expect caller "^#1 .* in main \(\) at crash.c:10"
expect threads "^  2 +Thread 0x[0-9a-f]+ \(LWP [0-9]+\)"
expect libs "Yes.*libc.so.6"
expect thread2 "in idle \(a=0x0\) at crash.c:4"
expect global '\$1 = 1234$'
expect local '\$2 = 42$'
echo "core ok"
echo "TEST PASS gdb"

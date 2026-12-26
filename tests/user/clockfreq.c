// adjtimex's rate, as Linux 7.0's NTP-steered timekeeping: ADJ_FREQUENCY
// and ADJ_TICK, and adjtime's 500 ppm slew, make CLOCK_MONOTONIC,
// REALTIME and BOOTTIME run that much faster or slower than
// CLOCK_MONOTONIC_RAW, through the vDSO and the syscall alike; cancelling
// the slew ends it. (Linux starts and ends a slew at its next second
// boundary, so those are measured after 1.1 s.) Each lead is compared with
// the expected one within a fifth plus 20 us.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <sys/timex.h>
#include <time.h>
#include <unistd.h>
#include <sys/syscall.h>
static long long ns(int id, int sys) { struct timespec t; if (sys) syscall(SYS_clock_gettime, id, &t); else clock_gettime(id, &t); return t.tv_sec * 1000000000LL + t.tv_nsec; }
// How far CLOCK id is ahead of MONOTONIC_RAW, in ns: read between two
// reads of that, as close together as they get in a few tries.
static long long ahead(int id, int sys) {
    long long best = 1LL << 62, d = 0;
    for (int k = 0; k < 20 && best > 2000; k++) {
        long long r = ns(CLOCK_MONOTONIC_RAW, sys), a = ns(id, sys), r2 = ns(CLOCK_MONOTONIC_RAW, sys);
        if (r2 - r < best) best = r2 - r, d = a - (r + r2) / 2;
    }
    return d;
}
// Over `ms`, how far it got further ahead, in us.
static long lead(int id, int ms, int sys) {
    long long a = ahead(id, sys);
    usleep(ms * 1000);
    return (ahead(id, sys) - a) / 1000;
}
static const char *bk(long us, long want) { long d = us - want; if (d < 0) d = -d; long tol = (want < 0 ? -want : want) / 5 + 20; return d <= tol ? "~expected" : "off"; }
static void show(const char *what, int ms, long want) {
    for (int sys = 0; sys < 2; sys++) {
        long m = lead(CLOCK_MONOTONIC, ms, sys), r = lead(CLOCK_REALTIME, ms, sys), b = lead(CLOCK_BOOTTIME, ms, sys);
        printf("%s (%s): monotonic %s, realtime %s, boottime %s\n", what, sys ? "syscall" : "vdso", bk(m, want), bk(r, want), bk(b, want));
        if (getenv("FQ_RAW")) printf("  raw %ld %ld %ld want %ld\n", m, r, b, want);
    }
}
int main(void) {
    struct timex t = {0};
    show("no adjustment", 500, 0);
    t.modes = ADJ_FREQUENCY; t.freq = 500L << 16; printf("freq +500ppm rc %d\n", adjtimex(&t));
    show("freq +500ppm", 1000, 500);
    t.modes = ADJ_FREQUENCY; t.freq = -(250L << 16); adjtimex(&t);
    show("freq -250ppm", 1000, -250);
    t.modes = ADJ_FREQUENCY; t.freq = 0; adjtimex(&t);
    t.modes = ADJ_TICK; t.tick = 10100; printf("tick 10100 rc %d\n", adjtimex(&t));
    show("tick 10100", 500, 5000);
    t.modes = ADJ_TICK; t.tick = 10000; adjtimex(&t);
    struct timeval d = {0, 200000}, old;
    printf("adjtime +200ms rc %d\n", adjtime(&d, &old));
    usleep(1100000);
    show("slewing", 1000, 500);
    d.tv_usec = 0; adjtime(&d, &old); printf("left after cancel > 0: %d\n", old.tv_usec > 0 || old.tv_sec > 0);
    usleep(1100000);
    show("after cancel", 500, 0);
    printf("TEST PASS clockfreq\n");
}
